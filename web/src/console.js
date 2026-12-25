import { illustration } from "./scenes.js";
import { charts } from "./telemetry.js";
import { orbit } from "./orbit.js";
import { story } from "./story.js";
import { createNetwork } from "./network.js";
import { animate } from "motion";
const { home, icon } = window.Sentinel;
let refresh;

const byId = (id) => document.getElementById(id);
const form = byId("replay-controls");
const scenario = byId("scenario");
const devices = byId("devices");
const source = byId("file-source");
const uploads = new Map();
let upload = null;
let activeCount = 8;
let demoNodes;
const noEndpoints = () => upload ? !Object.keys(upload.nodes).length : scenario.value === "cic2017";
const visibleNode = (id) => upload ? Object.hasOwn(upload.nodes, id) : !id.startsWith("workstation-") || Number(id.slice(12)) <= activeCount;
const speed = byId("speed");
const play = byId("play");
const canvas = byId("topology");

const alertList = byId("alerts");

let stream = null;
let playbackTimer;
let pendingFrames = [];
let completePlayback;
let lastFrameAt;

function schedulePlayback() {
  clearTimeout(playbackTimer);
  if (!stream) return;
  if (!pendingFrames.length) {
    completePlayback?.();
    return;
  }
  const delay = lastFrameAt === undefined ? 0 : lastFrameAt + 1000 / Number(speed.value) - performance.now();
  playbackTimer = setTimeout(() => {
    lastFrameAt = performance.now();
    renderTick(pendingFrames.shift());
    schedulePlayback();
  }, Math.max(0, delay));
}
let config;
let records = 0;
let alerts = 0;
let links = [];
let highlighted = new Set();

const coordinates = {
  "workstation-1": [-2.5, 0, -1.8],
  "workstation-2": [-1.3, 0.1, -2.5],
  "workstation-3": [0.4, 0.4, -2.5],
  "workstation-4": [2.2, 0, -1.8],
  "workstation-5": [2.7, 0.1, 0.3],
  "workstation-6": [1.7, 0, 2.05],
  "workstation-7": [-0.4, 0.25, 2.3],
  "workstation-8": [-2.4, 0, 1.6],
  gateway: [0, 0.85, 0],
  "dns-resolver": [1.35, 1.05, -0.85],
  "app-server": [-1.85, 0.55, 0.25],
  external: [1.62, 0.5, 1.15],
  "internal-services": [-0.95, 0.95, 0.98],
};

function setStatus(message, state = "ready") {
  byId("status-text").textContent = message;
  byId("status-text").dataset.state = state;
}

function setRunning(running) {
  play.replaceChildren();
  const glyph = document.createElement("span");
  glyph.setAttribute("aria-hidden", "true");
  glyph.innerHTML = icon(running ? "stop" : "play");
  play.append(glyph, running ? " Stop replay" : " Start replay");
  document.body.classList.toggle("running", running);
  source.disabled = running;
  scenario.disabled = running;
  devices.disabled = running || !!upload || scenario.value === "cic2017";
}

function finish(message, state) {
  stream?.close();
  stream = null;
  clearTimeout(playbackTimer);
  pendingFrames = [];
  completePlayback = undefined;
  lastFrameAt = undefined;
  setRunning(false);
  setStatus(message, state);
  byId("empty").querySelector("h3").textContent = "No alerts in this run";
  byId("empty").querySelector("p").textContent =
    records.toLocaleString() + " flows processed before the replay ended.";
  byId("timeline").hidden = frames.length < 2;
  byId("seek").max = Math.max(0, frames.length - 1);
  if (frames.length) inspectTime(frames.length - 1);
}

function addAlert(alert) {
  const entry = document.createElement("details");
  entry.className = "alert";
  entry.open = upload ? !alertList.children.length : scenario.value !== "cic2017";
  const title = document.createElement("summary");
  title.textContent = alert.severity === "review" ? "Review · " + alert.label : alert.label;
  if (alert.severity === "review") entry.classList.add("needs-review");
  if (noEndpoints()) {
    title.className = "prediction-alert";
    title.insertAdjacentHTML("afterbegin", icon("pulse"));
    const detail = document.createElement("small");
    const score = alert.confidence == null ? "Review" : Math.round(alert.confidence * 100) + "%";
    detail.textContent = alert.flow_id + " · " + score;
    title.append(detail);
  }
  const entity = document.createElement("div");
  entity.className = "entity";
  const node = upload ? alert.node : alert.entity;
  entity.textContent = upload ? alert.entity : config.nodes[node] ?? node;
  const metadata = document.createElement("div");
  metadata.className = "details";

  for (const value of [alert.severity + " severity", upload ? (upload.metadata ? "t+" + alert.recorded + "s" : "Batch " + (alert.timestamp + 1)) : "t+" + alert.timestamp + "s", alert.flow_id]) {
    const badge = document.createElement("span");
    badge.textContent = value;
    metadata.append(badge);
  }
  const confidence = document.createElement("div");
  confidence.className = "confidence";
  confidence.style.setProperty("--amount", Math.round(alert.confidence * 100) + "%");
  confidence.innerHTML = "<span>Detection score</span><b>" + Math.round(alert.confidence * 100) + "%</b>";
  if (alert.confidence == null) confidence.textContent = "Anomaly only · review required";
  const evidence = document.createElement("ul");
  for (const fact of alert.evidence) {
    const item = document.createElement("li");
    item.textContent = fact;
    evidence.append(item);
  }
  entry.append(title, entity, metadata, confidence, evidence);
  const inspect = document.createElement("button");
  inspect.type = "button";
  inspect.className = "textlink";
  inspect.textContent = "Inspect node ↗";
  inspect.onclick = () => {
    if (!stream) inspectTime(alert.timestamp);
    selectNode(node);
    canvas.scrollIntoView({ block: "center" });
  };
  if (node && Object.hasOwn(config.nodes, node)) entry.append(inspect);
  alertList.prepend(entry);
  if (!upload && !paused && scenario.value !== "cic2017") animate(entry, { opacity: [0, 1], y: [20, 0] }, { duration: 0.5 });
}

const predictionStyles = {
  BENIGN: ["#77dafa", "pulse", "Benign"],
  DoS: ["#ff839e", "layers", "DoS"],
  DDoS: ["#ffae75", "layers", "DDoS"],
  Bot: ["#bea3ff", "scan", "Bot"],
  PortScan: ["#f6d67d", "scan", "Port scan"],
  outlier: ["#7be4be", "pulse", "Baseline outlier"],
};

function previewCounts() {
  const counts = {};
  // Saved uploads expose activity totals in their option captions.
  for (const [key, caption] of Object.entries(upload?.activities ?? {})) {
    if (scenario.value !== "all" && scenario.value !== key) continue;
    const match = caption.match(/[(]([0-9]+)[)]$/);
    if (match) counts[key] = Number(match[1]);
  }
  return counts;
}

function showFrame(tick) {
  if (!noEndpoints()) return;
  const panel = byId("distribution");
  const sources = byId("sources");
  const counts = tick ? tick.counts : previewCounts();
  const total = Object.values(counts).reduce((sum, n) => sum + n, 0);
  const caption = tick ? tick.mark : upload ? "File preview" : "Friday holdout";
  const totals = {};
  for (const frame of frames) {
    for (const [key, value] of Object.entries(frame.counts)) {
      totals[key] = (totals[key] ?? 0) + value;
    }
  }
  byId("frame-time").textContent = frames.length ? "All processed frames" : "Awaiting replay";
  sources.replaceChildren();
  if (!frames.length) sources.textContent = "Class totals will update as each batch arrives.";
  if (frames.length && !Object.keys(totals).length) sources.textContent = "No matching flows yet.";
  if (!panel.firstElementChild) {
    panel.innerHTML = '<div class="batch-ring"><div>' + icon("layers") +
      '<strong></strong><small></small></div></div><div class="batch-key"><h3></h3><div></div></div>';
  }
  const ring = panel.firstElementChild;
  ring.querySelector("strong").textContent = !tick && !upload ? "Ready" : total.toLocaleString();
  ring.querySelector("small").textContent = !tick && !upload ? "Replay" : total === 1 ? "Flow" : "Flows";
  panel.querySelector("h3").textContent = caption;
  const key = panel.querySelector(".batch-key > div");
  key.replaceChildren();
  if (!total) key.textContent = tick ? "No matching flows in this batch." : "Start replay to see class predictions.";
  let offset = 0;
  const segments = [];
  for (const [label, [color, glyph, name]] of Object.entries(predictionStyles)) {
    if (totals[label]) {
      const line = document.createElement("div");
      line.className = "batch-total";
      line.style.setProperty("--tone", color);
      line.innerHTML = icon(glyph) + name + "<b>" + totals[label].toLocaleString() + "</b>";
      sources.append(line);
    }
    const n = counts[label];
    if (!n) continue;
    const share = n / total * 100;
    segments.push(color + " " + offset + "% " + (offset + share) + "%");
    offset += share;
    const row = document.createElement("div");
    row.className = "batch-row";
    row.style.setProperty("--tone", color);
    row.innerHTML = icon(glyph) + "<span>" + name + "</span><b>" + n.toLocaleString() +
      "</b><small>" + Number(share.toFixed(1)) + "%</small><i></i>";
    row.querySelector("i").style.setProperty("--share", share + "%");
    key.append(row);
  }
  ring.style.setProperty("--segments", segments.length ? "conic-gradient(" + segments.join(",") + ")" : "#284765");
}

function renderTick({ second, flows, alerts: newAlerts, links: latestLinks, counts, first, last, alert_count = newAlerts.length }) {
  const mark = upload ? (upload.metadata ? "t+" + first + (last === first ? "" : "–" + last) + "s" : "Rows " + first + "–" + last) : "t+" + second + "s";
  if (second >= 0) frames.push({ mark, counts, links: latestLinks, flows, alerts: newAlerts, alert_count });
  else {
    frames = [];
    byId("timeline").hidden = true;
  }
  refresh(frames, second, true);
  showFrame(frames[second]);
  records += flows;
  alerts += alert_count;
  links = latestLinks;
  byId("metric-time").textContent = upload ? (second + 1) + "/" + upload.duration : "00:" + String(second + 1).padStart(2, "0");
  byId("metric-flows").textContent = records.toLocaleString();
  byId("metric-rate").textContent = flows.toLocaleString();
  byId("metric-alerts").textContent = alerts.toLocaleString();
  byId("progress").value = second + 1;
  byId("metric-alerts").classList.toggle("hot", alerts > 0);
  for (const alert of newAlerts) {
    highlighted.add(upload ? alert.node : alert.entity);
    addAlert(alert);
  }
  byId("empty").hidden = alerts > 0;
  byId("empty").querySelector("h3").textContent = "Monitoring traffic";
  byId("empty").querySelector("p").textContent = upload ? "Showing evidence from this upload." : "Monitoring the selected replay.";
  if (second < 0) {
    rates = [];
    selectNode("");
  } else rates.push(flows);
  const peak = Math.max(1, ...rates);
  byId("trend").firstElementChild.setAttribute(
    "points",
    rates.map((v, i) => [(i * 125) / Math.max(1, (upload?.duration ?? config.duration) - 1), 38 - (36 * v) / peak].join(",")).join(" "),
  );
  updateNode();
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!config) return;
  if (stream) {
    finish("Replay stopped");
    return;
  }
  activeCount = scenario.value === "cic2017" ? 8 : Number(devices.value);
  records = 0;
  alerts = 0;
  links = [];
  highlighted = new Set();
  alertList.replaceChildren();
  renderTick({ second: -1, flows: 0, alerts: [], links: [] });
  setRunning(true);
  setStatus("Connecting to replay");
  const params = new URLSearchParams({ scenario: scenario.value, speed: "4", devices: devices.value });
  if (upload) {
    params.set("scenario", "upload");
    params.set("run", upload.id);
    params.set("activity", scenario.value);
    params.delete("devices");
  }
  const replayStream = new EventSource("/api/replay?" + params);
  stream = replayStream;
  replayStream.addEventListener("open", () => {
    if (stream === replayStream) setStatus(upload ? "Replaying " + upload.name : scenario.value === "cic2017"
      ? "Friday holdout · simulated clock · no device IDs" : "Replay streaming");
  });
  replayStream.addEventListener("tick", (message) => {
    if (stream !== replayStream) return;
    pendingFrames.push(JSON.parse(message.data));
    if (pendingFrames.length === 1) schedulePlayback();
  });
  replayStream.addEventListener("complete", (event) => {
    if (stream !== replayStream) return;
    replayStream.close();
    completePlayback = () => reportCompletion(event);
    schedulePlayback();
  });
  function reportCompletion(event) {
    if (upload) {
      const { rows, alert_count, shown } = JSON.parse(event.data);
      finish(rows.toLocaleString() + " flows · " + alert_count + (alert_count === 1 ? " alert" : " alerts") +
        (shown < alert_count ? " · " + shown + " examples shown" : ""));
      return;
    }
    if (scenario.value === "cic2017") {
      const summary = JSON.parse(event.data);
      finish(summary.correct + "/" + summary.rows + " classified correctly · device IDs unavailable");
      return;
    }
    finish(
        scenario.value === "blind"
          ? "Revealed · " + JSON.parse(event.data).scenario + " · " + alerts + (alerts === 1 ? " alert" : " alerts")
          : "Replay complete",
      );
  }
  replayStream.addEventListener("error", () => {
    if (stream === replayStream) finish("Replay connection failed. Try starting again.", "error");
  });
});

let rates = [],
  selected = "",
  frames = [];
function inspectTime(second) {
  const tick = frames[second];
  if (!tick) return;
  refresh(frames, second, false);
  showFrame(tick);
  links = tick.links;
  byId("seek").value = second;
  byId("instant").textContent = tick.mark + " · " + tick.flows + " flows";
  highlighted = new Set(frames.slice(0, second + 1).flatMap((frame) => frame.alerts.map((a) => upload ? a.node : a.entity)));
  updateNode();
}
byId("seek").oninput = (e) => inspectTime(Number(e.target.value));
const motion = byId("motion");
let paused = matchMedia("(prefers-reduced-motion: reduce)").matches;
function syncMotion() {
  document.body.classList.toggle("paused", paused);
  motion.innerHTML = icon(paused ? "play" : "pause");
  motion.setAttribute("aria-label", paused ? "Play motion" : "Pause motion");
}
motion.onclick = () => {
  paused = !paused;
  syncMotion();
};
syncMotion();

function selectNode(id) {
  selected = id;
  byId("node").value = id;
  updateNode();
}
function updateNode() {
  const detail = byId("node-detail");
  if (!selected) {
    detail.textContent = "Select a node to inspect its latest connections.";
    return;
  }
  const current = links.filter(([a, b]) => a === selected || b === selected);
  detail.textContent =
    (highlighted.has(selected) ? "Alert in this run · " : "") +
    (current
      .map(([a, b, n]) => (a === selected ? "→ " + config.nodes[b] : "← " + config.nodes[a]) + " (" + n + ")")
      .join(" · ") || "No flows in the latest batch");
}
byId("node").onchange = (e) => selectNode(e.target.value);

// Rotate world-space coordinates, then project into a perspective camera.
// The landing scene is illustrative. Only replay events provide console traffic.
function topology(surface, preview) {
  const ctx = surface.getContext("2d");
  let gpu;
  try {
    gpu = createNetwork(coordinates, config.nodes, preview ? () => true : visibleNode);
  } catch (error) {
    console.warn("Using canvas topology", error);
  }
  let yaw = -0.14,
    pitch = 0.48,
    zoom = 1,
    drag,
    points = [],
    hover = "",
    visible = false;
  const clamp = (v, a, b) => Math.min(b, Math.max(a, v));
  const reset = () => {
    yaw = -0.14;
    pitch = 0.64;
    zoom = 1;
  };
  reset();
  const magnify = (amount) => (zoom = clamp(zoom + amount, 0.65, 1.8));
  if (!preview) {
    byId("zoom-in").onclick = () => magnify(0.15);
    byId("zoom-out").onclick = () => magnify(-0.15);
    byId("reset-view").onclick = reset;
    byId("expand").onclick = () => {
      const open = surface.parentElement.classList.toggle("expanded");
      document.body.classList.toggle("locked", open);
      byId("expand").innerHTML = icon(open ? "close" : "expand");
      byId("expand").setAttribute("aria-label", open ? "Close expanded topology" : "Expand topology");
      document
        .querySelectorAll("header,.controls,.heading,.evidence,.telemetry")
        .forEach((el) => (el.inert = open));
    };
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && document.body.classList.contains("locked")) byId("expand").click();
    });
  }
  const hit = (e) => {
    const box = surface.getBoundingClientRect();
    return (
      points
        .slice()
        .reverse()
        .find((n) => Math.hypot(n.x - e.clientX + box.left, n.y - e.clientY + box.top) < 20)?.id || ""
    );
  };
  surface.onpointerdown = (e) => {
    if (e.button !== 0) return;
    surface.setPointerCapture(e.pointerId);
    drag = { x: e.clientX, y: e.clientY, yaw, pitch };
  };
  surface.onpointermove = (e) => {
    if (drag) {
      yaw = drag.yaw + (e.clientX - drag.x) * 0.008;
      pitch = clamp(drag.pitch + (e.clientY - drag.y) * 0.006, -1.45, 1.45);
    } else {
      hover = hit(e);
      surface.style.cursor = hover && !preview ? "pointer" : "grab";
    }
  };
  surface.onpointerleave = () => (hover = "");
  surface.onpointerup = (e) => {
    if (drag && !preview && Math.hypot(e.clientX - drag.x, e.clientY - drag.y) < 6) selectNode(hit(e));
    drag = null;
  };
  surface.onlostpointercapture = () => (drag = null);
  surface.onkeydown = (e) => {
    const commands = {
      ArrowRight: () => (yaw += 0.13),
      ArrowLeft: () => (yaw -= 0.13),
      ArrowUp: () => (pitch += 0.1),
      ArrowDown: () => (pitch -= 0.1),
      "+": () => magnify(0.1),
      "-": () => magnify(-0.1),
      Home: reset,
    };
    if (Object.hasOwn(commands, e.key)) {
      e.preventDefault();
      commands[e.key]();
      pitch = clamp(pitch, -1.45, 1.45);
    }
  };
  function draw(t) {
    const w = surface.clientWidth,
      h = surface.clientHeight,
      dpr = Math.min(devicePixelRatio, 2);
    if (!w || !h) return;
    if (surface.width !== Math.round(w * dpr) || surface.height !== Math.round(h * dpr)) {
      surface.width = Math.round(w * dpr);
      surface.height = Math.round(h * dpr);
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    const scale = zoom * Math.min(w / 7.25, h / 4.3);
    if (preview && !drag && !paused) yaw += 0.0015;
    const angle = yaw;
    if (gpu) {
      points = gpu(
        ctx,
        w,
        h,
        dpr,
        { pitch, yaw: angle, zoom, links, selected, highlighted, hover, upload },
        paused ? 0 : t,
      );
      return;
    }
    const ca = Math.cos(angle),
      sa = Math.sin(angle),
      cp = Math.cos(pitch),
      sp = Math.sin(pitch);
    function project(x, y, z) {
      const depth = (x * sa + z * ca) * cp + y * sp;
      const factor = 10 / (10 - depth);
      return {
        x: w / 2 + (x * ca - z * sa) * scale * factor,
        y: h * 0.52 + ((x * sa + z * ca) * sp - y * cp) * scale * factor,
        depth,
        factor,
      };
    }
    function ball(x, y, r, color) {
      ctx.fillStyle = color;
      ctx.beginPath();
      ctx.arc(x, y, r, 0, Math.PI * 2);
      ctx.fill();
    }
    // Concentric range markers and a dotted plane make depth readable.
    for (let i = 1; i <= 4; i++) {
      ctx.beginPath();
      for (let j = 0; j <= 96; j++) {
        const a = (j * Math.PI) / 48,
          p = project(Math.cos(a) * i, -0.24, Math.sin(a) * i);
        ctx.lineTo(p.x, p.y);
      }
      ctx.lineWidth = 1;
      ctx.strokeStyle = "#6caaff23";
      ctx.stroke();
    }
    ctx.fillStyle = "#85afff44";
    for (let x = -15; x <= 15; x++)
      for (let z = -13; z <= 13; z++) {
        const p = project(x * 0.34, -0.24, z * 0.34);
        ctx.fillRect(p.x, p.y, 1, 1);
      }
    points = Object.entries(coordinates)
      .filter(([id]) => preview || visibleNode(id))
      .map(([id, pos]) => ({ id, ...project(...pos) }))
      .sort((a, b) => a.depth - b.depth);
    const nodes = new Map(points.map((n) => [n.id, n]));
    for (const n of points) {
      if (upload) break;
      const g = nodes.get("gateway");
      ctx.beginPath();
      ctx.moveTo(n.x, n.y);
      ctx.lineTo(g.x, g.y);
      ctx.strokeStyle = "#659af34a";
      ctx.stroke();
    }
    for (const [a, b, count] of links) {
      const start = nodes.get(a),
        end = nodes.get(b);
      if (!start || !end || a === b) continue;
      const color = highlighted.has(a) || highlighted.has(b) ? "#ff677f" : "#58dfff";
      const bend = Math.min(76, Math.hypot(end.x - start.x, end.y - start.y) * 0.35);
      ctx.beginPath();
      ctx.moveTo(start.x, start.y);
      ctx.quadraticCurveTo((start.x + end.x) / 2, (start.y + end.y) / 2 - bend, end.x, end.y);
      ctx.strokeStyle = color + "90";
      ctx.lineWidth = Math.min(3, 0.8 + count * 0.18);
      ctx.stroke();
      const f = paused ? 0.5 : (t / 1700 + count * 0.17 + start.depth + 5) % 1;
      ball(
        start.x + (end.x - start.x) * f,
        start.y + (end.y - start.y) * f - 2 * bend * f * (1 - f),
        2,
        color,
      );
    }
    const labels = [];
    for (const n of points) {
      const { x, y, id, factor } = n,
        device = id.startsWith("workstation");
      const hot = highlighted.has(id),
        focus = selected === id || hover === id;
      const color = hot ? "#ff637f" : device ? "#729dff" : "#61edff";
      const radius = (device ? 5 : 7) * factor;
      const glow = ctx.createRadialGradient(x, y, 0, x, y, radius * 5);
      glow.addColorStop(0, color + "a0");
      glow.addColorStop(1, color + "00");
      ball(x, y, radius * 5, glow);
      ball(x, y, radius, color);
      ball(x - 1, y - 1, radius * 0.55, "#efffff");
      if (focus || hot) {
        ctx.beginPath();
        ctx.arc(x, y, radius + 6 + (paused ? 0 : Math.sin(t / 300) * 2), 0, Math.PI * 2);
        ctx.lineWidth = 1.6;
        ctx.strokeStyle = focus ? "white" : color;
        ctx.stroke();
      }
      if (!hot && !focus && (preview || (w < 490 && device))) continue;
      const label =
        !upload && device && !focus
          ? "WS " + id.split("-")[1]
          : upload ? config.nodes[id].slice(0, 24) : config.nodes[id].replace("Other internal services", "Internal services");
      labels.push({ x, y, label, color, priority: focus ? 2 : hot ? 1 : 0 });
    }
    ctx.font = "600 11px Manrope, sans-serif";
    ctx.textAlign = "center";
    const placed = [];
    for (const item of labels.sort((a, b) => b.priority - a.priority)) {
      const half = ctx.measureText(item.label).width / 2 + 4;
      const x = clamp(item.x, half, w - half);
      const y = [item.y + 24, item.y - 16, item.y + 40, item.y - 32].find(
        (y) =>
          y > 12 &&
          y < h - 4 &&
          !points.some((p) => Math.abs(p.x - x) < half + 6 && Math.abs(p.y - y + 4) < 12) &&
          !placed.some((p) => Math.abs(p.x - x) < p.half + half && Math.abs(p.y - y) < 14),
      );
      if (!y) continue;
      placed.push({ x, y, half });
      ctx.lineWidth = 4;
      ctx.strokeStyle = "#081222";
      ctx.strokeText(item.label, x, y);
      ctx.fillStyle = item.priority ? item.color : "#d9e8ff";
      ctx.fillText(item.label, x, y);
    }
  }
  let last = 0,
    previous;
  function frame(t) {
    if (!visible) return;
    if (t - last > (stream || drag || selected || hover ? 14 : 30)) {
      const state = [
        yaw,
        pitch,
        zoom,
        selected,
        hover,
        links,
        highlighted,
        surface.clientWidth,
        surface.clientHeight,
        paused,
        stream,
      ];
      if ((!paused && gpu) || state.some((value, i) => value !== previous?.[i])) draw(t);
      previous = state;
      last = t;
    }
    requestAnimationFrame(frame);
  }
  new IntersectionObserver(([entry]) => {
    if (entry.isIntersecting && !visible) {
      visible = true;
      requestAnimationFrame(frame);
    } else if (!entry.isIntersecting) visible = false;
  }).observe(surface);
}

function landing() {
  const show = illustration(byId("preview"), () => paused);
  const examples = {
    flood: [
      "app-server",
      "external",
      "Watch a sudden burst of requests converge on a single service from many sources.",
    ],
    beacon: [
      "workstation-3",
      "external",
      "Look for a device contacting the same destination at regular intervals with nearly identical transfer sizes.",
    ],
    dns: [
      "workstation-5",
      "dns-resolver",
      "Investigate unusually long, high-entropy query names and uncommon DNS record types.",
    ],
    encrypted: [
      "workstation-6",
      "external",
      "Inspect unusual fingerprint and packet-size patterns without decrypting a session.",
    ],
    recon: [
      "workstation-7",
      "internal-services",
      "Spot a workstation contacting many destinations and services in a single second.",
    ],
    exfil: [
      "workstation-8",
      "external",
      "Compare outbound volume with incoming bytes to identify unusually asymmetric transfers.",
    ],
  };
  Object.entries(examples).forEach(([key, [id, other, description]], i) => {
    const button = document.createElement("button");
    button.innerHTML = "<small>0" + (i + 1) + "</small><span></span>" + icon("arrow");
    button.querySelector("span").textContent = config.scenarios[key];
    byId("threats").append(button);
    button.onclick = () => {
      for (const el of byId("threats").children) el.setAttribute("aria-pressed", el === button);
      show(i);
      byId("description").textContent = description;
      if (!paused) animate(byId("description"), { opacity: [0, 1], x: [12, 0] }, { duration: 0.42 });
      byId("try").href = "/lab?demo=" + key;
    };
  });
  byId("threats").firstChild.click();
}
if (home) {
  orbit(() => paused);
  story(() => paused);
} else document.title = "Replay console · SentinelFlow";
window.addEventListener("hashchange", () => {
  if (home && location.hash === "#console") location.replace("/lab");
});
fetch("/api/scenarios")
  .then((r) => {
    if (!r.ok) throw Error();
    return r.json();
  })
  .then(async (data) => {
    config = data;
    if (home) return landing();
    demoNodes = { ...config.nodes };
    const query = new URLSearchParams(location.search);
    const files = await fetch("/api/uploads", { cache: "no-store" }).then(r => {
      if (!r.ok) throw Error("Upload replay unavailable. Restart SentinelFlow.");
      return r.json();
    });
    for (const file of files) {
      uploads.set(String(file.id), file);
      source.add(new Option("#" + file.id + " · " + file.name, file.id));
    }
    source.add(new Option("Simulation · generated traffic", "demo"));
    const model = await fetch("/api/model").then(r => r.json()).catch(() => ({}));
    if (model.replay) source.add(new Option("CIC-IDS2017 · Friday holdout", "holdout"));
    if (query.has("upload") && !uploads.has(query.get("upload"))) throw Error("Upload expired. Analyze the file again.");
    source.value = query.get("upload") ?? (files.length ? String(files[0].id) : model.replay ? "holdout" : "demo");
    if (query.has("demo") && !query.has("upload")) source.value = "demo";
    source.onchange = (event) => {
      if (event) {
        const url = new URL(location.href);
        url.searchParams.delete("demo");
        url.searchParams.delete("upload");
        if (uploads.has(source.value)) url.searchParams.set("upload", source.value);
        history.replaceState(null, "", url);
      }
      upload = uploads.get(source.value) ?? null;
      scenario.replaceChildren();
      if (upload) {
        scenario.add(new Option(upload.metadata ? "All activity" : "All predictions", "all"));
        for (const [key, name] of Object.entries(upload.activities)) scenario.add(new Option(name, key));
      } else if (source.value === "holdout") {
        scenario.add(new Option("All predictions", "cic2017"));
      } else {
        for (const [key, name] of Object.entries(config.scenarios)) scenario.add(new Option(name, key));
        scenario.add(new Option("Combined anomalies", "mixed"));
        scenario.add(new Option("Blind detection", "blind"));
        scenario.value = "recon";
      }
      for (const key of Object.keys(config.nodes)) delete config.nodes[key];
      Object.assign(config.nodes, upload?.nodes ?? demoNodes);
      byId("node").replaceChildren(new Option("Inspect a node", ""));
      for (const [key, name] of Object.entries(config.nodes)) byId("node").add(new Option(name, key));
      devices.parentElement.hidden = source.value !== "demo";
      for (const el of document.querySelectorAll(".map .legend,.map .actions,.map .inspect,#topology")) el.hidden = noEndpoints();
      document.querySelector("#frame-time").previousElementSibling.textContent = noEndpoints() ? "Prediction totals" : "Top sources";
      byId("distribution").hidden = !noEndpoints();
      document.querySelector(".map h2").textContent = noEndpoints() ? "Predictions by batch" : "Network topology";
      document.querySelector(".map .legend span").textContent = upload ? "Endpoint" : "Device";
      document.querySelector(".map .legend span:nth-child(2)").textContent = upload ? "Endpoint" : "Service";
      document.querySelector(".map .legend span:nth-child(2)").hidden = !!upload;
      byId("progress").max = upload?.duration ?? config.duration;
      byId("metric-time").previousElementSibling.textContent = upload ? "Frame" : "Replay time";
      byId("metric-rate").previousElementSibling.textContent = upload ? "Flows / frame" : "Flows / sim second";
      document.querySelector(".telemetry small").textContent = upload ? "Flows / frame" : "Flows / simulated second";
      byId("source-note").textContent = upload ? (upload.metadata
        ? "Recorded seconds · Activity filters alerts while keeping surrounding traffic."
        : "File order · Filter by model prediction. Outliers alone require review.") +
        (noEndpoints() ? " No endpoint IDs supplied." : upload.grouped ? " Less frequent endpoints are grouped." : "")
        : source.value === "demo" ? "Generated traffic · Select a file above to replay its observations." : "Friday holdout sample · Synthetic clock · No device IDs.";
      scenario.onchange();
    };
    scenario.onchange = () => {
      records = alerts = 0;
      highlighted = new Set();
      alertList.replaceChildren();
      byId("distribution").replaceChildren();
      renderTick({second:-1, flows:0, alerts:[], links:[]});
      byId("empty").querySelector("h3").textContent = "Ready to replay";
      byId("empty").querySelector("p").textContent = "Start replay to inspect detection evidence.";
      setRunning(false);
      setStatus("Ready to replay");
    };
    const tabs = document.createElement("div");
    tabs.className = "speeds";
    tabs.setAttribute("role", "group");
    tabs.setAttribute("aria-label", "Replay speed");
    speed.style.display = "none";
    speed.after(tabs);
    for (const option of speed.options) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.textContent = option.text;
      btn.onclick = () => {
        speed.value = option.value;
        speed.onchange();
      };
      tabs.append(btn);
    }
    speed.onchange = () => {
      schedulePlayback();
      tabs.style.setProperty("--selected", speed.selectedIndex);
      Array.from(tabs.children).forEach((b, i) => b.setAttribute("aria-pressed", i === speed.selectedIndex));
    };
    speed.onchange();
    byId("progress").max = config.duration;
    scenario.disabled = play.disabled = false;
    setRunning(false);
    setStatus("Ready to replay");
    refresh = charts(config.duration, config.nodes, inspectTime, (id) => {
      selectNode(id);
      canvas.scrollIntoView({ block: "center" });
    });
    source.onchange();
    topology(canvas, false);
    const demo = new URLSearchParams(location.search).get("demo");
    if (demo && Object.hasOwn(config.scenarios, demo)) {
      const key = upload && !upload.metadata ? {recon:"PortScan", flood:"DDoS"}[demo] : demo;
      if (upload && (!key || !Object.hasOwn(upload.activities, key))) {
        setStatus(config.scenarios[demo] + " unavailable in this upload. Choose a recorded activity.");
        return;
      }
      scenario.value = key;
      speed.value = "2";
      speed.onchange();
      form.requestSubmit();
    }
  })
  .catch((error) => {
    console.error(error);
    if (home) byId("threats").textContent = "Scenarios unavailable. Refresh to retry.";
    else setStatus(error.message || "Scenarios unavailable. Refresh to retry.", "error");
  });
