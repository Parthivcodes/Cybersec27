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
  function report(parent, data) {
    if (data.alerts) {
      add(parent, "h3", data.scenario + " · " + data.rows + " flows · " + data.alerts.length + " alerts");
      for (const alert of data.alerts) {
        details(parent, alert.label + " · " + alert.entity + " · " + alert.severity, [
          alert.flow_id + " · t+" + alert.timestamp + "s · " + percent(alert.confidence),
          ...alert.evidence,
        ]);
      }
      return;
    }
    add(parent, "h3", data.flagged + " flagged / " + data.rows + " valid flows");
    add(parent, "p", data.skipped + " skipped · " + data.anomalies + " baseline outliers");
    const grid = add(parent, "div", "");
    grid.className = "pipeline-grid";
    for (const [name, count] of Object.entries(data.counts)) {
      const card = add(grid, "article", "");
      add(card, "p", name);
      add(card, "h2", count.toLocaleString());
    }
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
  function performanceReport(data) {
    add(
      output,
      "h3",
      percent(data.metrics.accuracy) + " accuracy · " + data.test.toLocaleString() + " test flows",
    );
    add(
      output,
      "p",
      "Friday captures · " +
        data.train.toLocaleString() +
        " training rows · stratified holdout from the same captures. Performance on other networks is unknown.",
    );
    const grid = add(output, "div", "");
    grid.className = "pipeline-grid";
    for (const key of ["precision", "recall", "f1-score"]) {
      const card = add(grid, "article", "");
      add(card, "p", "Macro " + key);
      const value = data.metrics["macro avg"][key];
      const title = add(card, "h2", percent(value));
      const bar = add(card, "div", "");
      bar.className = "score-line";
      bar.style.width = value * 100 + "%";
      if (!quiet) animate(0, value, { duration: 0.9, onUpdate: (v) => (title.textContent = percent(v)) });
    }
    add(output, "h3", "Confusion matrix");
    add(output, "p", "Rows show actual labels. Columns show predicted labels.");
    const table = add(output, "table", "");
    const head = add(table, "tr", "");
    for (const label of ["Actual", ...data.labels]) add(head, "th", label);
    data.matrix.forEach((row, index) => {
      const line = add(table, "tr", "");
      add(line, "th", data.labels[index]);
      row.forEach((value, column) => {
        const cell = add(line, "td", value);
        if (column === index) cell.className = "correct";
      });
    });
    add(
      output,
      "p",
      "Isolation Forest flagged " + percent(data.anomaly_rate) + " of held-out benign flows as outliers.",
    );
  }
  async function request(url, options) {
    const response = await fetch(url, options);
    const data = await response.json();
    if (!response.ok) throw Error(data.error);
    return data;
  }
  upload.onsubmit = async (event) => {
    event.preventDefault();
    const file = upload.querySelector("input").files[0];
    const button = upload.querySelector("button");
    output.replaceChildren();
    printButton.hidden = true;
    button.disabled = true;
    statusLine.textContent = "Analyzing flows…";
    try {
      const type = file.name.toLowerCase().endsWith(".json") ? "application/json" : "text/csv";
      const data = await request("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": type },
        body: file,
      });
      report(output, data);
      printButton.hidden = false;
      statusLine.textContent = "Analysis saved to investigation history.";
    } catch (error) {
      statusLine.textContent = error.message;
    } finally {
      button.disabled = false;
    }
  };
  async function init() {
    if (page === "history") {
      const runs = await request("/api/history");
      document.querySelector("#category").textContent = "Local history / Latest 100";
      if (!runs.length) statusLine.textContent = "Complete a replay or analyze a file to see it here.";
      for (const run of runs) {
        const box = details(output, "#" + run.id + " · " + run.kind + " · " + run.created + " UTC", []);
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
        const panel = document.createElement("div");
        panel.className = "pipeline-grid";
        document.querySelector("#filters").before(panel);
        for (const kind of ["Replay", "Blind replay", "Dataset"]) {
          const tile = add(panel, "article", "");
          add(tile, "small", kind);
          add(tile, "h2", runs.filter((r) => r.kind === kind).length);
        }
      }
      printButton.hidden = !runs.length;
    } else {
      const data = await request("/api/performance");
      if (page === "analyze") {
        upload.hidden = false;
        data.features.forEach((name) => add(document.querySelector("#fields"), "span", name));
      } else {
        document.querySelector("#category").textContent = "CIC-IDS2017 / Validation";
        performanceReport(data);
        add(output, "h3", "Scores by class");
        for (const label of data.labels) {
          const m = data.metrics[label];
          details(output, label + " · " + percent(m["f1-score"]) + " F1", [
            "Precision " + percent(m.precision),
            "Recall " + percent(m.recall),
            m.support + " test flows",
          ]);
        }
        add(output, "h3", "Replay engine benchmark");
        add(
          output,
          "p",
          "Recorded on 23 December 2026 with Python 3.12.6 on Windows. Each run processed 32,775 simulated records against a target of 1,000 flows/s.",
        );
        const runs = add(output, "div", "");
        runs.className = "pipeline-grid";
        [172455, 192234, 175458].forEach((speed, index) => {
          const tile = add(runs, "article", "");
          add(tile, "small", "Run 0" + (index + 1) + " / flows per second");
          add(tile, "h2", speed.toLocaleString());
        });
        add(
          output,
          "p",
          "These short, unpaced runs measure simulated flow generation, scoring and alert serialization. They exclude file inference, network delivery and browser rendering.",
        );
        printButton.hidden = false;
      }
    }
  }
  init().catch((error) => {
    statusLine.textContent = error.message;
  });

  const drop = document.querySelector("#drop"),
    input = drop.querySelector("input");
  input.onchange = () =>
    (drop.querySelector("strong").textContent = input.files[0]?.name || "Choose a file or drop it here");
  drop.ondragover = (e) => {
    e.preventDefault();
    drop.classList.add("over");
  };
  drop.ondragleave = () => drop.classList.remove("over");
  drop.ondrop = (e) => {
    e.preventDefault();
    drop.classList.remove("over");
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
