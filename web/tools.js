const page = location.pathname.slice(1);
const titles = {analyze:"Analyze network flows",history:"Investigation history",performance:"Model performance"};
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
  const box = add(parent,"details","");
  add(box,"summary",title);
  for (const fact of facts) add(box,"p",fact);
  return box;
}
function report(parent, data) {
  if (data.alerts) {
    add(parent,"h3",data.scenario + " · " + data.rows + " flows · " + data.alerts.length + " alerts");
    for (const alert of data.alerts) {
      details(parent,alert.label + " · " + alert.entity + " · " + alert.severity,
        [alert.flow_id + " · t+" + alert.timestamp + "s · " + percent(alert.confidence), ...alert.evidence]);
    }
    return;
  }
  add(parent,"h3",data.flagged + " flagged / " + data.rows + " valid flows");
  add(parent,"p",data.skipped + " skipped · " + data.anomalies + " baseline outliers");
  const grid = add(parent,"div","");
  grid.className = "pipeline-grid";
  for (const [name,count] of Object.entries(data.counts)) {
    const card = add(grid,"article","");
    add(card,"p",name);
    add(card,"h2",count.toLocaleString());
  }
  add(parent,"p","First 30 flagged rows. Scores show classifier support. Differences from the normal median provide context.");
  for (const flow of data.examples) {
    details(parent,"Row " + flow.row + " · " + flow.label + " " + percent(flow.score) +
      (flow.unusual ? " · Outlier" : ""),flow.evidence);
  }
}
function performanceReport(data) {
  add(output,"h3",percent(data.metrics.accuracy) + " accuracy · " + data.test.toLocaleString() + " test flows");
  add(output,"p","Friday captures · " + data.train.toLocaleString() + " training rows · stratified holdout from the same captures. Performance on other networks is unknown.");
  const grid = add(output,"div","");
  grid.className = "pipeline-grid";
  for (const key of ["precision","recall","f1-score"]) {
    const card = add(grid,"article","");
    add(card,"p","Macro " + key);
    add(card,"h2",percent(data.metrics["macro avg"][key]));
  }
  add(output,"h3","Confusion matrix");
  add(output,"p","Rows show actual labels. Columns show predicted labels.");
  const table = add(output,"table","");
  const head = add(table,"tr","");
  for (const label of ["Actual",...data.labels]) add(head,"th",label);
  data.matrix.forEach((row,index) => {
    const line = add(table,"tr","");
    add(line,"th",data.labels[index]);
    row.forEach((value,column) => {
      const cell = add(line,"td",value);
      if (column === index) cell.className = "correct";
    });
  });
  add(output,"p","Isolation Forest flagged " + percent(data.anomaly_rate) + " of held-out benign flows as outliers.");
}
async function request(url,options) {
  const response = await fetch(url,options);
  const data = await response.json();
  if (!response.ok) throw Error(data.error);
  return data;
}
upload.onsubmit = async event => {
  event.preventDefault();
  const file = upload.querySelector("input").files[0];
  const button = upload.querySelector("button");
  output.replaceChildren();
  printButton.hidden = true;
  button.disabled = true;
  statusLine.textContent = "Analyzing flows…";
  try {
    const type = file.name.toLowerCase().endsWith(".json") ? "application/json" : "text/csv";
    const data = await request("/api/analyze",{method:"POST",headers:{"Content-Type":type},body:file});
    report(output,data);
    printButton.hidden = false;
    statusLine.textContent = "Analysis saved to investigation history.";
  } catch (error) { statusLine.textContent = error.message; }
  finally { button.disabled = false; }
};
async function init() {
  if (page === "history") {
    const runs = await request("/api/history");
    if (!runs.length) statusLine.textContent = "Complete a replay or analyze a file to see it here.";
    for (const run of runs) {
      const box = details(output,"#" + run.id + " · " + run.kind + " · " + run.created + " UTC",[]);
      report(box,run);
    }
    printButton.hidden = !runs.length;
  } else {
    const data = await request("/api/performance");
    if (page === "analyze") {
      upload.hidden = false;
      document.querySelector("#fields").textContent = data.features.join(" · ");
    } else performanceReport(data);
  }
}
init().catch(error => { statusLine.textContent = error.message; });
