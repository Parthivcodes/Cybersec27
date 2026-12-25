export function build(parent, tag, cls, text) {
  const n = document.createElement(tag);
  n.className = cls;
  if (text != null) n.textContent = text;
  parent.append(n);
  return n;
}
const fmt = (n) => n.toLocaleString(),
  pct = (n) => (100 * n).toFixed(2) + "%";
const colors = ["#94c4ff", "#95efd9", "#baaaff", "#ff9baf"];
export function gauge(parent, label, value, ratio, i = 0) {
  const tile = build(parent, "article", "gauge");
  tile.style.setProperty("--tint", colors[i % 4]);
  tile.style.setProperty("--delay", i * 0.08 + "s");
  const face = build(tile, "div", "dial");
  face.innerHTML =
    '<svg viewBox="0 0 100 100" aria-hidden="true"><circle cx="50" cy="50" r="43"/><circle cx="50" cy="50" r="43" pathLength="100" stroke-dasharray="' +
    100 * ratio +
    ' 100"/><circle cx="50" cy="50" r="33" pathLength="100" stroke-dasharray=".65 2.475"/></svg>';
  const info = build(tile, "div", "gauge-text");
  build(info, "small", "", label);
  build(info, "strong", "", value);
}
export function strip(parent, label, value, ratio, color) {
  const row = build(parent, "div", "measure");
  build(row, "span", "", label);
  build(row, "b", "", value);
  row.style.setProperty("--size", ratio * 100 + "%");
  row.style.setProperty("--tint", color);
}
export function results(output, d) {
  const top = build(output, "section", "overview");
  const dial = build(top, "div", "gauges");
  gauge(dial, "Accuracy", pct(d.metrics.accuracy), d.metrics.accuracy);
  ["precision", "recall", "f1-score"].forEach((key, i) =>
    gauge(
      dial,
      "Macro " + (i === 2 ? "F1" : key),
      pct(d.metrics["macro avg"][key]),
      d.metrics["macro avg"][key],
      i + 1,
    ),
  );
  build(
    top,
    "p",
    "scope",
    "Random Forest · " +
      fmt(d.train) +
      " training flows  /  " +
      fmt(d.test) +
      " Friday 2017 test flows. Macro scores exclude absent classes. " +
      (d.comparison ? "These gauges cover the standard 8-field model. See extended results below." :
        "Training includes Friday and Wednesday 2017."),
  );
  const pair = build(output, "div", "comparison");
  const matrix = build(pair, "section", "report-panel");
  build(matrix, "small", "", "01  /  Classification");
  build(matrix, "h3", "", "Confusion matrix");
  build(matrix, "p", "", "Rows show actual labels. Columns show predictions.");
  const table = build(matrix, "table", "heat");
  const header = table.insertRow();
  for (const label of ["Actual", ...d.labels]) build(header, "th", "", label);
  const hint = build(matrix, "output", "hint", "Select a cell to inspect its share of the actual class.");
  d.matrix.forEach((row, i) => {
    const tr = table.insertRow();
    build(tr, "th", "", d.labels[i]);
    const sum = row.reduce((x, y) => x + y, 0);
    row.forEach((n, j) => {
      const btn = build(tr.insertCell(), "button", "cell", fmt(n));
      const color = i === j ? "93,169,255" : "255,130,149";
      btn.style.background =
        "rgba(" + color + "," + (n ? 0.13 + 0.52 * Math.pow(n / sum, 0.32) : 0.025) + ")";
      const msg =
        d.labels[i] + " → " + d.labels[j] + " · " + fmt(n) + " of " + fmt(sum) + " (" + pct(n / sum) + ")";
      btn.setAttribute("aria-label", msg);
      btn.onfocus = btn.onmouseenter = btn.onclick = () => (hint.textContent = msg);
    });
  });
  const classes = build(pair, "section", "report-panel");
  build(classes, "small", "", "02  /  Per-class metrics");
  build(classes, "h3", "", "Scores by class");
  build(classes, "p", "", "Select a label for precision, recall and test support.");
  d.labels.forEach((name, i) => {
    const m = d.metrics[name],
      box = build(classes, "details", "class-row");
    const head = build(box, "summary", "");
    strip(head, name, m.support ? pct(m["f1-score"]) + " F1" : "No Friday samples", m["f1-score"], colors[i % colors.length]);
    build(
      box,
      "p",
      "",
      "Precision " + pct(m.precision) + " · Recall " + pct(m.recall) + " · " + fmt(m.support) + " flows",
    );
  });
  build(
    classes,
    "p",
    "scope",
    (d.novelty ? "Isolation Forest and nearest-neighbor checks flagged " : "Isolation Forest flagged ") + pct(d.anomaly_rate) + " of held-out benign flows as outliers.",
  );
  if (d.comparison) {
    const section = build(output, "section", "report-panel");
    build(section, "h3", "", "Extended classifier · 29 features");
    build(section, "p", "scope", "2018 rows show standard → extended recall. 2017 rows show extended recall only because the standard model may have seen them. Training includes CIC-IDS2017 and CSE-CIC-IDS2018. Matching extended training profiles excluded. Grouped checks share a capture with training.");
    if (d.training_days) build(section, "p", "scope", "Training captures · " + d.training_days);
    for (const [name, check] of Object.entries(d.comparison)) {
      const [date, scope] = name.replace(".pcap_ISCX", "").replace("Friday-WorkingHours-", "Friday 2017 · ").split("_");
      build(section, "h4", "", date.replace(/(20\d\d)/, " $1") +
        (scope === "external" ? " · separate capture" : " · grouped holdout"));
      const { baseline, candidate } = check;
      build(section, "p", "scope", fmt(candidate.scored) + " scored · " +
        fmt(check.excluded_training_overlap) + " overlapping rows excluded · " +
        fmt(candidate.excluded) + " unsupported labels");
      build(section, "p", "scope", "Extended accuracy " + (100 * candidate.accuracy).toFixed(4) + "%");
      for (const [label, row] of Object.entries(candidate.classes)) {
        if (!row.support) continue;
        const before = baseline.classes[label].recall;
        const comparison = date.includes("2018") ? pct(before) + " → " : "";
        strip(section, label + " recall", comparison + pct(row.recall), row.recall, colors[1]);
        build(section, "p", "scope", fmt(row.missed) + " of " + fmt(row.support) +
          " misclassified · Precision " + (row.precision == null ? "—" : pct(row.precision)));
      }
    }
  }
  if (d.monday) {
    const m = d.monday;
    build(classes, "h3", "", "Monday · benign traffic check");
    build(classes, "p", "scope", fmt(m.rows) + " unseen benign flows · " +
      pct(m.false_positive_rate) + " classifier false positives · " +
      pct(m.review_rate) + " flagged including outliers. Friday-only classifier false positives on the same rows: " + fmt(m.friday_only ?? 0));
  }
  if (d.wednesday) {
    const section = build(output, "section", "report-panel");
    build(section, "small", "", "03 / Wednesday capture");
    build(section, "h3", "", "Wednesday review rates");
    build(section, "p", "scope", "Each bar includes classifier alerts and outliers. Training included Wednesday benign, Hulk and Slowloris examples. GoldenEye, Slowhttptest and Heartbleed were withheld. A flag does not identify the correct attack type. Excluded " + fmt(d.wednesday.excluded) + " invalid or overlapping flows.");
    Object.entries(d.wednesday.labels).forEach(([label, stats], i) => {
      const row = build(section, "details", "class-row");
      const head = build(row, "summary", "");
      strip(head, label, pct(stats.flagged / stats.rows), stats.flagged / stats.rows, colors[i % colors.length]);
      build(row, "p", "", fmt(stats.flagged) + " of " + fmt(stats.rows) + " flagged. Classifier alerts: " + fmt(stats.classified) + ". Outliers: " + fmt(stats.outliers) + ". These can overlap. Friday-only classifier alerts on these same rows: " + fmt(stats.friday_only ?? 0) + ".");
    });
  }
  const bench = build(output, "section", "report-panel benchmark");
  const intro = build(bench, "div", "");
  build(intro, "small", "", "04 / Recorded 25 Dec 2026");
  build(intro, "h3", "", "118,769 simulated flows/s");
  build(intro, "p", "", "1,607,416 flows across 25 combined and 25 normal runs on Windows 11, Python 3.12.6. Includes generation, detection and alert serialization. Excludes file inference, transport and rendering.");
  const chart = build(bench, "div", "runs");
  [1.81, 3.98, 4.55].forEach((v, i) =>
    strip(chart, ["p50", "p95", "p99"][i] + " detection + JSON", v + " ms", v / 5, colors[i]),
  );
}
export function archive(output, runs) {
  const panel = build(document.createDocumentFragment(), "div", "gauges archive");
  document.querySelector("#filters").before(panel);
  ["Replay", "Blind replay", "Dataset", "Dataset replay"].forEach((k, i) => {
    const count = runs.filter((r) => r.kind === k || (k === "Dataset" && r.kind === "Metadata")).length;
    gauge(panel, ["Replays", "Blind replays", "File analyses", "CIC replays"][i], count, count / runs.length, i);
  });
}
export function fileStats(parent, d) {
  const row = build(parent, "div", "file-summary");
  gauge(row, "Flagged", fmt(d.flagged) + " / " + fmt(d.rows), d.flagged / d.rows, 3);
  const chart = build(row, "div", "distribution");
  Object.entries(d.counts).forEach(([key, n], i) =>
    strip(chart, key, fmt(n) + " · " + pct(n / d.rows), n / d.rows, colors[i % 4]),
  );
}
export function runHeader(box, run) {
  const summary = box.querySelector("summary");
  summary.replaceChildren();
  build(summary, "small", "run-id", "#" + String(run.id).padStart(3, "0"));
  const title = build(summary, "span", "record-name");
  build(title, "b", "", run.scenario || "File analysis");
  build(title, "small", "", run.kind + " · " + run.created + " UTC");
  build(summary, "span", "record-count", fmt(run.rows) + " flows");
  const n = run.alert_count ?? run.alerts?.length ?? run.flagged;
  build(
    summary,
    "span",
    n ? "record-flag" : "record-clear",
    n ? (run.alerts ? n + (n === 1 ? " alert" : " alerts") : n + " flagged") : "Clear",
  );
}
