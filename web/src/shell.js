import { results, archive, fileStats, runHeader, build } from "./reports.js";
import { animate, stagger } from "motion";
const quiet = matchMedia("(prefers-reduced-motion: reduce)").matches;
const paths = {
  arrow: "M5 19 19 5M6 5h13v13",
  down: "M12 3v18m-7-7 7 7 7-7",
  play: "M7 4v16l13-8Z",
  pause: "M8 5v14M16 5v14",
  stop: "M5 5h14v14H5Z",
  layers: "m2 7 10-5 10 5-10 5ZM2 12l10 5 10-5M2 17l10 5 10-5",
  pulse: "M2 12h5l3-9 4 18 3-9h5",
  menu: "M3 8h18M3 16h18",
  close: "M5 5l14 14M19 5 5 19",
  scan: "M3 9V4h5m8 0h5v5m0 6v5h-5m-8 0H3v-5m0-3h18",
  reset: "M3 10a9 9 0 1 1 2 8M3 4v6h6",
  expand: "M3 9V3h6M15 3h6v6M3 15v6h6m6 0h6v-6",
  upload: "M12 16V3m-6 6 6-6 6 6M3 15v6h18v-6",
};
function icon(name) {
  return '<svg aria-hidden="true" viewBox="0 0 24 24"><path d="' + paths[name] + '"/></svg>';
}
const home = document.documentElement.classList.contains("home");
const nav = home
  ? [
      ["#coverage", "Threats"],
      ["#pipeline", "How it works"],
      ["/analyze", "Analyze file"],
      ["/performance", "Model results"],
    ]
  : [
      ["/lab", "Replay console"],
      ["/analyze", "Analyze file"],
      ["/history", "Investigations"],
      ["/performance", "Model results"],
    ];
document.querySelector("header").innerHTML = `
<div class="wrap nav">
<a href="/" class="brand" aria-label="SentinelFlow home">
<svg viewBox="0 0 40 40" aria-hidden="true"><path fill="currentColor" stroke="none" d="M20 1 38 11 30 15.5 20 10 3 19V10ZM3 23 19 14.5 27 19 11 27.5ZM37 21V30L20 39 3 30 11 25.5 20 30.5Z" fill-rule="nonzero"/></svg>SentinelFlow</a>
<nav id="navigation">${nav.map(([url, name]) => '<a href="' + url + '" ' + (url === location.pathname ? 'aria-current="page"' : "") + ">" + name + "</a>").join("")}</nav>
${home ? '<a class="pill" href="/lab">Launch console ' + icon("arrow") + "</a>" : '<small class="local"><i class="signal"></i> Local</small>'}
<button class="icon menu" aria-controls="navigation" aria-expanded="false" aria-label="Menu">${icon("menu")}</button>
</div>`;
if (!home) {
  document.body.classList.add("ops");
  document.querySelector("nav").insertAdjacentHTML("beforebegin", "<small class=nav-label>Workspace</small>");
  document
    .querySelector(".local")
    .insertAdjacentHTML("beforebegin", "<a class=return-home href=/>← &nbsp; Back to overview</a>");
  document
    .querySelectorAll("nav a")
    .forEach((el, i) => el.insertAdjacentHTML("afterbegin", icon(["pulse", "upload", "layers", "scan"][i])));
  if (!quiet)
    animate(
      ".heading, .controls, .metrics, .desk",
      { opacity: [0, 1], y: [18, 0] },
      { delay: stagger(0.07), duration: 0.48 },
    );
}
const menu = document.querySelector(".menu");
function toggleNav(open) {
  document.querySelector("nav").classList.toggle("open", open);
  menu.setAttribute("aria-expanded", open);
  menu.innerHTML = icon(open ? "close" : "menu");
}
menu.onclick = (e) => {
  e.stopPropagation();
  toggleNav(menu.getAttribute("aria-expanded") !== "true");
};
document.addEventListener("click", (e) => {
  if (!menu.contains(e.target)) toggleNav(false);
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && menu.getAttribute("aria-expanded") === "true") {
    toggleNav(false);
    menu.focus();
  }
});
document.querySelectorAll("[data-icon]").forEach((el) => (el.innerHTML = icon(el.dataset.icon)));

if (document.querySelector("#report")) {
  const page = location.pathname.slice(1);
  document.body.dataset.view = page;
  const titles = {
    analyze: "Analyze network flows",
    history: "Investigation history",
    performance: "Model performance",
  };
  document.title = titles[page] + " · SentinelFlow";
  document.querySelector("#title").textContent = titles[page];
  const output = document.querySelector("#results");
  const statusLine = document.querySelector("#status");
  const upload = document.querySelector("#upload");
  const printButton = document.querySelector("#print");
  printButton.onclick = () => window.print();

  function add(parent, tag, text) {
    const node = document.createElement(tag);
    node.textContent = text;
    parent.append(node);
    return node;
  }
  function percent(value) {
    return (100 * value).toFixed(2) + "%";
  }
  function details(parent, title, facts) {
    const box = add(parent, "details", "");
    add(box, "summary", title);
    for (const fact of facts) add(box, "p", fact);
    return box;
  }
  function replayLink(parent, id, filename) {
    const link = build(parent, "a", "textlink", "Replay " + filename + " →");
    link.href = "/lab?upload=" + id;
  }
  function report(parent, data) {
    if (data.alerts) {
      const meta = build(parent, "div", "run-meta");
      if (data.seed != null) build(meta, "small", "", "Seed " + data.seed);
      if (data.devices) build(meta, "small", "", data.devices + " workstations");
      if (data.kind === "Metadata") build(meta, "small", "", "Metadata detectors");
      build(meta, "small", "", data.rows + (data.scenario === "Passive PCAP" ? " packets inspected" : " flows inspected"));
      if (data.scenario === "Passive PCAP") build(meta, "small", "", data.skipped + " unsupported packets skipped");
      const count = data.alert_count ?? data.alerts.length;
      build(meta, "small", "", count === 1 ? "1 alert" : count + " alerts");
      if (count > data.alerts.length) build(meta, "small", "", "First " + data.alerts.length + " shown");
      if (data.correct != null) build(meta, "small", "", data.correct + " correct predictions");
      for (const alert of data.alerts) {
        const record = details(parent, alert.label + " · " + alert.entity + " · " + alert.severity, [
          alert.flow_id + " · t+" + alert.timestamp + "s · " + (alert.confidence == null ? "Outlier review" : percent(alert.confidence)),
          ...alert.evidence,
        ]);
        record.open = true;
      }
      return;
    }
    add(parent, "h3", data.flagged + " flagged / " + data.rows + " valid flows");
    if (data.feature_count) {
      add(parent, "p", data.feature_count === 23
        ? "23 features · trained on CIC 2017 and 2018. Some flows from these captures were used for training."
        : "8 features · trained on CIC 2017. This model missed most attacks in the 2018 checks.");
      add(parent, "p", "Scores describe model votes. Verify findings against the input source and units.");
    }
    add(parent, "p", data.skipped + " skipped · " + data.anomalies + " baseline outliers");
    fileStats(parent, data);
    add(
      parent,
      "p",
      "First 30 flagged rows. Scores show classifier support. Differences from the normal median provide context.",
    );
    for (const flow of data.examples) {
      details(
        parent,
        "Row " +
          flow.row +
          " · " +
          flow.label +
          " " +
          percent(flow.score) +
          (flow.unusual ? " · Outlier" : ""),
        flow.evidence,
      );
    }
  }
  async function request(url, options) {
    const response = await fetch(url, options);
    const data = await response.json();
    if (!response.ok) throw Error(data.error);
    return data;
  }
  function uploadProblem(file) {
    if (!file?.size) return "Choose a nonempty flow file.";
    if (!/[.](csv|json|pcap|cap)$/i.test(file.name)) return "Choose a CSV, JSON or PCAP file.";
    const max = /[.]csv$/i.test(file.name) ? upload.dataset.csvMb : upload.dataset.otherMb;
    if (file.size > Number(max) * 1_000_000) return "File limit is " + max + " MB for this format.";
    return "";
  }
  upload.onsubmit = async (event) => {
    event.preventDefault();
    const file = upload.querySelector("input").files[0];
    const button = upload.querySelector("button");
    const problem = uploadProblem(file);
    if (problem) {
      statusLine.textContent = problem;
      return;
    }
    output.replaceChildren();
    printButton.hidden = true;
    button.disabled = true;
    input.disabled = true;
    upload.classList.add("busy");
    statusLine.textContent = file.size > Number(upload.dataset.otherMb) * 1_000_000
      ? "Analyzing flows… Large CSV files can take several minutes. Keep this tab open."
      : "Analyzing flows…";
    try {
      const type = /[.](pcap|cap)$/i.test(file.name) ? "application/vnd.tcpdump.pcap" :
        file.name.toLowerCase().endsWith(".json") ? "application/json" : "text/csv";
      const data = await request("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": type, "X-File-Name": encodeURIComponent(file.name) },
        body: file,
      });
      if (data.upload) replayLink(output, data.run_id, data.upload);
      report(output, data);
      printButton.hidden = false;
      statusLine.textContent = "Analysis saved to investigation history.";
    } catch (error) {
      statusLine.textContent = error instanceof TypeError
        ? "Connection lost during analysis. Check the local server and Investigations before retrying."
        : error.message;
    } finally {
      button.disabled = false;
      input.disabled = false;
      upload.classList.remove("busy");
    }
  };
  async function init() {
    if (page === "history") {
      const runs = await request("/api/history");
      document.querySelector("#category").textContent = "Local history / Latest 100";
      if (!runs.length) {
        statusLine.className = "blank";
        statusLine.innerHTML =
          icon("layers") +
          "<strong>No saved investigations</strong>Complete a replay or analyze a file to see it here.<a href=/lab>Open console ↗</a>";
      }
      for (const run of runs) {
        const box = details(output, "#" + run.id + " · " + run.kind + " · " + run.created + " UTC", []);
        runHeader(box, run);
        if (run.upload) replayLink(box, run.id, run.upload);
        report(box, run);
        const download = add(box, "button", "Export JSON ↓");
        download.className = "textlink";
        download.onclick = () => {
          const file = new Blob([JSON.stringify(run, null, 2)], { type: "application/json" });
          const link = document.createElement("a");
          link.href = URL.createObjectURL(file);
          link.download = "sentinelflow-run-" + run.id + ".json";
          link.click();
          setTimeout(() => URL.revokeObjectURL(link.href), 1000);
        };
      }

      const search = document.querySelector("#search"),
        kind = document.querySelector("#kind");
      document.querySelector("#filters").hidden = !runs.length;
      search.oninput = kind.onchange = () => {
        let shown = 0;
        Array.from(output.children).forEach((box, i) => {
          box.hidden =
            (kind.value && runs[i].kind !== kind.value) ||
            !box.textContent.toLowerCase().includes(search.value.toLowerCase().trim());
          if (!box.hidden) shown++;
        });
        statusLine.textContent = shown + " of " + runs.length + " investigations";
        printButton.hidden = !shown;
      };
      if (runs.length) {
        search.oninput();
        archive(output, runs);
      }
      printButton.hidden = !runs.length;
    } else {
      const data = await request("/api/performance");
      if (page === "analyze") {
        upload.hidden = false;
        data.features.forEach((name) => add(document.querySelector("#fields"), "span", name));
      } else {
        document.querySelector("#category").textContent = "CIC-IDS2017 / Validation";
        results(output, data);
        printButton.hidden = false;
      }
    }
  }
  init().catch((error) => {
    statusLine.textContent = error.message;
  });

  const drop = document.querySelector("#drop"),
    input = drop.querySelector("input"),
    fileHint = drop.querySelector("span"),
    defaultFileHint = fileHint.textContent;
  input.onchange = () => {
    const f = input.files[0];
    drop.classList.toggle("chosen", !!f);
    drop.querySelector("strong").textContent = f?.name || "Drop your flow file here";
    const problem = f ? uploadProblem(f) : "";
    fileHint.textContent = f ? (f.size / 1000000).toFixed(2) + " MB" : defaultFileHint;
    drop.querySelector("em").textContent = f ? "Replace file" : "Browse files";
    output.replaceChildren();
    statusLine.textContent = problem;
    printButton.hidden = true;
  };
  drop.ondragover = (e) => {
    e.preventDefault();
    drop.classList.add("over");
  };
  drop.ondragleave = () => drop.classList.remove("over");
  drop.ondrop = (e) => {
    e.preventDefault();
    drop.classList.remove("over");
    if (input.disabled) return;
    if (e.dataTransfer.files.length === 1) {
      input.files = e.dataTransfer.files;
      input.onchange();
    } else statusLine.textContent = "Choose one file at a time.";
  };
  let closed = [];
  window.addEventListener("beforeprint", () => {
    closed = Array.from(output.querySelectorAll("details:not([open])"));
    closed.forEach((el) => (el.open = true));
  });
  window.addEventListener("afterprint", () => closed.forEach((el) => (el.open = false)));
}
window.Sentinel = { home, icon };
