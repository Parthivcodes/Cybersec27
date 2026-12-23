"use strict";

const byId = (id) => document.getElementById(id);
const form = byId("replay-controls");
const scenario = byId("scenario");
const speed = byId("speed");
const play = byId("play");
const canvas = byId("topology");
const context = canvas.getContext("2d");
const alertList = byId("alerts");
const initialAngle = -0.1;
let stream = null;
let config;
let records = 0;
let alerts = 0;
let links = [];
let highlighted = new Set();
let angle = initialAngle;
let pointer = null;

const coordinates = {
  "workstation-1": [-2.5, 0, -1.8],
  "workstation-2": [-1.3, .1, -2.5],
  "workstation-3": [.4, .4, -2.5],
  "workstation-4": [2.2, 0, -1.8],
  "workstation-5": [2.7, .1, .3],
  "workstation-6": [1.7, 0, 2.05],
  "workstation-7": [-.4, .25, 2.3],
  "workstation-8": [-2.4, 0, 1.6],
  "gateway": [0, .85, 0],
  "dns-resolver": [1.35, 1.05, -.85],
  "app-server": [-1.35, 1.05, -.30],
  "external": [1.4, .8, .95],
  "internal-services": [-.95, .95, .98],
};

function setStatus(message, state = "ready") {
  byId("status-text").textContent = message;
  byId("replay-status").dataset.state = state;
}

function setRunning(running) {
  play.replaceChildren();
  const icon = document.createElement("span");
  icon.setAttribute("aria-hidden", "true");
  icon.textContent = running ? "■" : "▶";
  play.append(icon, running ? " Stop replay" : " Start replay");
  scenario.disabled = running;
  speed.disabled = running;
}

function finish(message, state) {
  stream?.close();
  stream = null;
  setRunning(false);
  setStatus(message, state);
}

function addAlert(alert) {
  const entry = document.createElement("details");
  entry.className = "alert";
  entry.open = true;
  const title = document.createElement("summary");
  title.textContent = alert.label;
  const entity = document.createElement("div");
  entity.className = "entity";
  entity.textContent = config.nodes[alert.entity] ?? alert.entity;
  const metadata = document.createElement("div");
  metadata.className = "details";
  metadata.textContent = [
    alert.severity + " severity", Math.round(alert.confidence * 100) + "% model confidence",
    "t+" + alert.timestamp + "s", alert.flow_id,
  ].join(" · ");
  const evidence = document.createElement("ul");
  for (const fact of alert.evidence) {
    const item = document.createElement("li");
    item.textContent = fact;
    evidence.append(item);
  }
  entry.append(title, entity, metadata, evidence);
  alertList.prepend(entry);
}

function renderTick({ second, flows, alerts: newAlerts, links: latestLinks }) {
  records += flows;
  alerts += newAlerts.length;
  links = latestLinks;
  byId("metric-time").textContent = "00:" + String(second + 1).padStart(2, "0");
  byId("metric-flows").textContent = records.toLocaleString();
  byId("metric-rate").textContent = flows.toLocaleString();
  byId("metric-alerts").textContent = alerts.toLocaleString();
  byId("progress").value = second + 1;
  for (const alert of newAlerts) {
    highlighted.add(alert.entity);
    addAlert(alert);
  }
  byId("empty").hidden = alerts > 0;
  draw();
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!config) return;
  if (stream) {
    finish("Replay stopped");
    return;
  }
  records = 0;
  alerts = 0;
  links = [];
  highlighted = new Set();
  alertList.replaceChildren();
  renderTick({ second: -1, flows: 0, alerts: [], links: [] });
  setRunning(true);
  setStatus("Connecting to replay");
  const params = new URLSearchParams({ scenario: scenario.value, speed: speed.value });
  const replayStream = new EventSource("/api/replay?" + params);
  stream = replayStream;
  replayStream.addEventListener("open", () => {
    if (stream === replayStream) setStatus("Replay streaming");
  });
  replayStream.addEventListener("tick", (message) => {
    if (stream === replayStream) renderTick(JSON.parse(message.data));
  });
  replayStream.addEventListener("complete", (event) => {
    if (stream === replayStream) finish(scenario.value === "blind" ? "Revealed · " + JSON.parse(event.data).scenario + " · " + alerts + " alerts" : "Replay complete");
  });
  replayStream.addEventListener("error", () => {
    if (stream === replayStream) finish("Replay connection failed. Try starting again.", "error");
  });
});

function draw() {
  const width = canvas.clientWidth;
  const height = canvas.clientHeight;
  if (!width || !height) return;
  const resolution = Math.min(window.devicePixelRatio || 1, 2);
  if (canvas.width !== Math.round(width * resolution) || canvas.height !== Math.round(height * resolution)) {
    canvas.width = Math.round(width * resolution);
    canvas.height = Math.round(height * resolution);
  }
  context.setTransform(resolution, 0, 0, resolution, 0, 0);
  context.clearRect(0, 0, width, height);
  const scale = Math.min(width / 7.7, height / 4.6);
  const sin = Math.sin(angle);
  const cos = Math.cos(angle);

  function project([x, y, z]) {
    const rotatedX = x * cos - z * sin;
    const rotatedZ = x * sin + z * cos;
    const perspective = 10 / (10 - rotatedZ * .68);
    return {
      x: width / 2 + rotatedX * scale * perspective,
      y: height * .53 + (rotatedZ * .54 - y) * scale * perspective,
      depth: rotatedZ,
    };
  }

  function line(from, to, color, weight = 1) {
    context.strokeStyle = color;
    context.lineWidth = weight;
    context.beginPath();
    context.moveTo(from.x, from.y);
    context.lineTo(to.x, to.y);
    context.stroke();
  }

  for (let index = -4; index <= 4; index++) {
    line(project([-4, -.22, index]), project([4, -.22, index]), "#50739c33");
    line(project([index, -.22, -4]), project([index, -.22, 4]), "#50739c33");
  }

  const nodes = Object.entries(coordinates).map(([id, coordinate]) => ({ id, ...project(coordinate) }));
  const positions = new Map(nodes.map((node) => [node.id, node]));
  for (const node of nodes) {
    if (node.id !== "gateway") line(node, positions.get("gateway"), "#6689b24a");
  }
  for (const [source, target, count] of links) {
    const from = positions.get(source);
    const to = positions.get(target);
    if (!from || !to || source === target) continue;
    const warning = highlighted.has(source) || highlighted.has(target);
    line(from, to, warning ? "#ff9dab9c" : "#77eed68c", Math.min(4, 1 + count / 4));
  }

  const compact = width < 465;
  for (const node of nodes.sort((a, b) => a.depth - b.depth)) {
    const isDevice = node.id.startsWith("workstation");
    const warning = highlighted.has(node.id);
    const color = warning ? "#ff9dab" : isDevice ? "#7ea8fc" : "#77eed6";
    const radius = warning || !isDevice ? 7 : 5;
    context.beginPath();
    context.arc(node.x, node.y, radius + 6, 0, Math.PI * 2);
    context.fillStyle = color + "25";
    context.fill();
    context.beginPath();
    context.arc(node.x, node.y, radius, 0, Math.PI * 2);
    context.fillStyle = color;
    context.fill();
    const label = config?.nodes[node.id] ?? node.id;
    context.font = (compact ? "10" : "12") + "px system-ui";
    context.textAlign = "center";
    const shortLabel = compact && isDevice ? "PC " + node.id.split("-")[1]
      : node.id === "internal-services" ? "Internal services" : label;
    const labelX = Math.max(47, Math.min(width - 47, node.x));
    context.fillStyle = warning ? color : "#d0def3";
    context.strokeStyle = "#101723";
    context.lineWidth = 3;
    const labelY = node.y + (isDevice ? 21 : -12);
    context.strokeText(shortLabel, labelX, labelY);
    context.fillText(shortLabel, labelX, labelY);
  }
}

canvas.addEventListener("pointerdown", (event) => {
  if (pointer !== null || event.button !== 0) return;
  pointer = { id: event.pointerId, x: event.clientX };
  canvas.setPointerCapture(event.pointerId);
});
canvas.addEventListener("pointermove", (event) => {
  if (pointer?.id !== event.pointerId) return;
  angle += (event.clientX - pointer.x) * .012;
  pointer.x = event.clientX;
  draw();
});
canvas.addEventListener("lostpointercapture", () => { pointer = null; });
byId("reset-view").addEventListener("click", () => { angle = initialAngle; draw(); });
new ResizeObserver(draw).observe(canvas);

fetch("/api/scenarios")
  .then((response) => {
    if (!response.ok) throw new Error("Cannot load scenarios");
    return response.json();
  })
  .then((data) => {
    config = data;
    for (const [value, label] of Object.entries(config.scenarios)) {
      scenario.add(new Option(label, value));
    }
    scenario.add(new Option("Blind detection", "blind"));
    scenario.value = "recon";
    byId("progress").max = config.duration;
    scenario.disabled = false;
    play.disabled = false;
    setStatus("Ready to replay");
    draw();
  })
  .catch(() => setStatus("Scenarios could not load. Refresh to retry.", "error"));
