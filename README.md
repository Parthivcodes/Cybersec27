<div align="center">

# SentinelFlow

**HACK A THRONE 2027 · P15 · AI-Based Detection of Cyber Threats in Unidirectional IP Traffic**

[Start locally](#start-locally) · [Threat signatures](#threat-signatures) · [Model results](#model-results) · [Verification](#verification) · [Demo script](docs/walkthrough.md)

![SentinelFlow's orbital landing page](docs/ui/home.jpg)

</div>

What can a security analyst learn from a one-way copy of network traffic? SentinelFlow turns simulated IP flow records into **time-stamped alerts with evidence**. The monitor never probes a device, completes a handshake, sends a mitigation command or decrypts a payload.

## Start locally

The replay uses Python 3.10+ and the included browser bundles. No dataset, npm install or cloud account is needed for the replay.

```sh
git clone --branch main https://github.com/Parthivcodes/Cybersec27.git
cd Cybersec27
python app.py
```

Open [SentinelFlow](http://127.0.0.1:8787/) or [start the reconnaissance demo](http://127.0.0.1:8787/lab?demo=recon). On Windows, use `py -3.12 app.py` if the default Python command opens the Microsoft Store. The [Windows launcher](Start-SentinelFlow.cmd) uses .venv when available and otherwise runs python.

### Investigate a replay

1. In **Replay console**, select **Simulation** and run *Normal activity* at 4× to see a baseline. Then run *Network reconnaissance*.
2. Watch Workstation 7 turn red. The alert explains how many destination and service pairs the detector saw in one second.
3. After the run, select the red volume bar or **Inspect node**. The map shows connections at that second. The counters summarize the entire run.
4. Open **Investigations** to filter completed runs, expand the evidence or export JSON and PDF. Try *Blind detection* to hide the scenario until completion.

![Console with Workstation 7 highlighted and the corresponding volume bar selected](docs/ui/console.jpg)

<details>
<summary><b>Expand the 3D map and investigation history</b></summary>

Drag the scene or focus the map and use the arrow keys. Zoom with the controls, press Home to reset, and press Escape to leave the expanded view. The node selector provides a text view of connections.

![Expanded 3D topology showing connections at the alert second](docs/ui/expanded.jpg)

![Local archive filtered to replays, with a saved alert expanded](docs/ui/archive.jpg)

Each run covers 32 simulated seconds. Generated frames are session-only. Upload frames are retained with their investigation. SQLite retains up to 100 completed summaries, including up to 30 flagged examples per upload.

</details>

## Threat signatures

<table>
<tr><td width="49%">
<img src="docs/ui/signatures.gif" alt="Animated illustrations of requests converging, periodic beacons, DNS entropy, session fingerprints, scanning and outbound transfer">
</td><td>

| Replay | Evidence |
| --- | --- |
| Traffic flood | Request rate and distinct sources |
| Repeated beaconing | Cadence and byte-size variation |
| Suspicious DNS | Query length, entropy and uncommon types |
| Encrypted session | Fingerprint rarity and repeated packet sizes |
| Reconnaissance | Destination and service fan-out |
| Possible exfiltration | Outbound bytes and traffic asymmetry |

</td></tr>
</table>

The illustrations explain patterns. The console draws its links from the replay stream. Globe arcs do not identify actual network locations.

<details>
<summary><b>How a flow becomes an alert</b></summary>

![The one-way mirror stage in the interactive pipeline](docs/ui/pipe0.jpg)

```mermaid
flowchart LR
  A[Simulated flows] --> B[One-second batches]
  K[Classic PCAP] --> L[Packet metadata]
  L --> B
  M[Ordered metadata files] --> B
  N[JSON Lines via stdin] --> O[Windowed detectors and stdout]
  B --> C[Feature windows]
  C --> D[Six fitted scores]
  D --> E[Alert and evidence]
  E --> F[Browser via SSE]
  G[Local CSV or JSON] --> H[Random Forest and Isolation Forest]
  H --> I[File report]
  I --> J[(Local history)]
  E --> J
```

[fixtures.py](fixtures.py) supplies fictional records. [detector.py](detector.py) fits six scoring models across 24 deterministic seeds. Each compares a log-transformed feature with a normal reference and a typical positive peak. Beaconing tracks the latest eight observations per connection across up to 300 seconds. A score of 0.65 can trigger one alert per category and entity per run.

An alert records relative time, a contributing flow ID, class, device, severity, score and observations. Scores describe simulated patterns and have no real-world probability calibration.

</details>

## Model results

SentinelFlow has two distinct evaluation paths.

| Path | Data | How to interpret it |
| --- | --- | --- |
| Streaming replay | Six simulated threat classes and a normal baseline | Held-out fixture tests check timing, device and evidence. |
| Offline analysis | CIC-IDS2017 Friday captures | The classifier achieved **99.70% accuracy** over 13,197 test rows from the same captures as training. Related sessions may cross the split. |

The Friday evaluation has four represented classes. The fifth training label, DoS, has no Friday ground truth. Isolation Forest also flags unusual rows, including some benign ones. See the [evaluation data](evaluation.json) and [audit limitations](docs/p15-validation.md) before interpreting results on other networks.

[![Model results with accuracy, macro metrics, confusion matrix and benchmark](docs/ui/model.jpg)](evaluation.json)

<details>
<summary><b>Set up optional file analysis with Python 3.12</b></summary>

![File upload and the eight required numeric flow fields](docs/ui/analyze.jpg)


Run from the project directory with Python 3.12. Keep the generated data directory local.

    python -m pip install -r requirements.txt
    python download.py
    python analysis_engine.py
    python app.py --open

The downloader retrieves three Friday CSVs plus Monday and Wednesday CSVs (about 615 MB total, Python 3.12 recommended, SHA-256 checked) from a pinned [community mirror](https://huggingface.co/datasets/c01dsnap/CIC-IDS2017/tree/4e9edfa727f800b6f595bc2ee7420527156562b2). Source credit goes to [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html), I. Sharafaldin, A. H. Lashkari and A. A. Ghorbani, Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization, ICISSP 2018.

Choose Analyze file. Supply a CSV or JSON array of objects with the eight numeric CICFlowMeter fields shown on screen. Keep original units including microseconds for duration and inter-arrival time. CIC CSV uploads support up to 5 GB with temporary disk space for the upload. Multi-batch replay summarizes predictions without endpoint geometry. Metadata CSV, JSON and PCAP retain the 32 MB and 50,000 record limits. CIC-IDS2018 abbreviations are accepted. CSV Label values are used after inference for classifier metrics on supported classes only. Invalid numeric rows are skipped. Only load locally trained model files.

The offline analyzer uses a 64-tree Random Forest with depth capped at 18 and at least two records per leaf for BENIGN, Bot, DDoS, DoS and PortScan. Baseline review combines an Isolation Forest (0.5% contamination) with a distance check against benign training records. The latter standardizes log-transformed features and compares the third neighbor distance with the 99.5th percentile on a separate eighth of those benign records. Either check can trigger review. Outliers can be benign. The six live scenario detectors use the separate streaming models described above.

Friday preprocessing removes repeated feature vectors and conflicting labels, samples up to 25,000 flows per class, and holds out 25% by stratified random split with seed 27. Related sessions may span both splits. The expanded classifier adds Wednesday examples described below. The performance page reports classifier metrics and the benign outlier rate separately.

Training replaces the local model and regenerates evaluation.json. Keep trusted model artifacts, investigation data and uploads local. Use this prototype on localhost for a single user.

</details>

## Verification

```sh
python -m unittest discover -s tests -v
python benchmark.py
```

Four tests cover 84 held-out replays, HTTP behavior and streaming. The fixture checks require correct positive alerts within six simulated seconds of onset. HTTP tests write local history, so use a disposable copy to preserve prior runs.

On 24 December 2026, Windows 11 with Python 3.12.10 on Intel64 Family 6 Model 186 processed **167,382 records at 69,541 flows/s** across 25 mixed and 25 benign synthetic runs. The benchmark uses 4 to 8 workstations and 100 background flows per tick. All 150 expected alerts appeared without extra alerts. Generation is included in throughput. Batch detection plus JSON serialization took 0.54 ms at p50, 1.25 ms at p95 and 1.86 ms at p99. This short, unpaced test excludes transport, browser rendering and CIC inference.

## Repository guide

| Area | Entry points |
| --- | --- |
| Server and streaming | [HTTP and SSE](app.py) · [SQLite summaries](history_store.py) |
| Detection | [Replay fixtures](fixtures.py) · [Scoring](detector.py) · [Offline models](analysis_engine.py) |
| Visualization | [Orbital scene](web/src/orbit.js) · [Signature illustrations](web/src/scenes.js) · [Topology](web/src/network.js) |
| Analyst tools | [Console](web/src/console.js) · [Telemetry](web/src/telemetry.js) · [Reports](web/src/reports.js) |
| Flow analysis | [CSV processing](flow_analysis/) · [Model training](training/) · [Capture and streaming checks](validation/) |
| Validation | [Tests](tests/test_sentinelflow.py) · [Benchmark](benchmark.py) · [P15 validation](docs/p15-validation.md) |

<details>
<summary><b>Frontend build, rendering fallbacks and credits</b></summary>

The Python server uses the bundled frontend directly. The landing page and dashboard work without a CDN. Node.js is needed only to rebuild the bundles. Edit the HTML files and the modules in [web/src](web/src). Then run these commands from the project root.

    cd web
    npm ci
    npm run build

The build writes app.js, tools.js, styles.css and THIRD_PARTY.txt under web. Keep those outputs in sync with the source. The Python server has a fixed set of static routes.

Three.js renders the planet, sensor and interactive network with WebGL 2. Motion handles entrances and transitions. The landing page pause control stops ambient motion. Reduced motion follows the browser preference. Without WebGL, a static orbital background and Canvas topology remain available. The sensor is a visual explanation of read-only ingest. Globe paths and preview nodes do not represent observed IP locations. Only the console receives replay events. After playback, select a flow-volume bar to inspect connections and source counts for that second.

The Earth day, night and cloud maps are by [Solar System Scope](https://www.solarsystemscope.com/textures/) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The shader combines and recolors them for the orbital scene. See [library notices](web/THIRD_PARTY.txt) and [Manrope's license](web/Manrope-LICENSE.txt).

</details>
Blind detection selects a hidden scenario and seed and reveals the scenario after completion. Investigations stores the latest 100 completed run summaries in local SQLite, including up to 30 flagged examples per upload. Open details before printing to PDF. Run on localhost for single-user use.


### Backend integration

GET /api/model returns readiness and the active training generation. GET /api/performance returns the exported evaluation including the Monday background check. A fresh clone needs the training step to enable inference.

GET /api/replay?scenario=cic2017&seed=123&speed=4 runs the trained models on 960 held-out Friday records, balanced across four labels and shuffled. Each tick represents 30 flows at a synthetic cadence. The CSV lacks device identity and original timestamps, so these ticks have empty links. Outlier-only alerts have null classifier confidence. The completion event gives correct predictions, total rows, total alert count and the first 30 alerts. This replay is a demonstration subset of the existing holdout.

Simulated replay accepts seed (unsigned 32-bit), duration (24–120 seconds) and background (1–100 flows per second). Blind runs can be reproduced with the same seed and settings. Detection scores are tuned for the default background volume.

Monday validation excludes feature vectors present in Friday training. All remaining Monday labels are benign, so this check measures false alarms only. Outliers are review candidates. The two captures belong to the same research environment.

Completed uploads and replays include run_id. GET /api/history/{id} opens a saved investigation. Append ?download=1 for a JSON attachment. GET /api/analytics aggregates the last 100 runs by type, lists upload label counts and returns a chronological trend. Flagged counts represent unique review rows for uploads and alert events for replays.

### Validation scope

On 518,676 Monday benign rows the prior expanded classifier flagged 1,538 and the current classifier flagged 1,347. Combined review volume fell from 7,562 to 6,350. On Wednesday the combined checks flagged 2,592/5,491 Slowhttptest and 5,121/10,280 GoldenEye rows. These families were excluded from fitting and inspected during development. A separate Tuesday check after training and exclusion of exact training overlaps flagged 12,887/420,816 benign, 3,988/7,938 FTP-Patator and 42/5,736 SSH-Patator records. These are review rates within CIC-IDS2017. New environments and other traffic families need separate validation.

Use integer packet and byte counts, at least one packet per flow, and lengths compatible with each direction's packet count and maximum. For CIC review examples, optional Timestamp and Flow ID fields are retained. Missing times remain null, missing IDs use row numbers and missing endpoints remain null. Treat exact recurring transfers and single bulk upload warnings marked Review as prompts to check monitoring schedules and backups.

## Classifier evidence

For each of the first 30 review examples in a batch, the backend follows each Random Forest decision path. It assigns changes in the predicted class score to the feature at each split, then averages across trees. The baseline plus the signed contributions reconstructs the classifier score. The evidence lists the strongest changes in percentage points for positive predictions. These describe model behavior and do not establish causality. Anomaly-only findings use the normal medians for context.


## Combined replay and metadata files

Double-click Start-SentinelFlow.cmd on Windows. When port 8787 is busy the launcher opens the new version on a free port. Keep the local terminal open. This single-user service stores the last 100 investigations without authentication. Keep it bound to loopback.

Select Combined anomalies and choose 4 to 8 workstations. The replay API accepts scenario=mixed and devices=4..8. On smaller networks several signals can share a device. The count applies to simulations only.

In Analyze file, download the simulated JSON sample and upload it to exercise all six detectors without a trained CIC model. For your own passive metadata supply a CSV or JSON array using the sample schema. Use unique string IDs, integer seconds in ascending order, nonnegative byte counts and request counts, boolean flags, DNS entropy in bits per character and packet size spread in bytes. Use endpoint dns, tls or quic for the corresponding evidence. Beaconing groups by source, destination, service and port. Arbitrary address strings are supported. These conventions require preprocessing with a compatible exporter. The detector groups by second and deduplicates repeated detections per class and entity within the cooldown. History retains the first 30 alerts and the total. Never upload sensitive identifiers to a shared instance.

## Training and validation

The expanded model uses 78,589 training rows, including 25,000 benign, 12,000 Hulk and 2,000 Slowloris samples from Wednesday. Both attack families map to DoS. Wednesday rows matching the cleaned Friday feature pool are excluded before sampling. The separate Friday-only comparator and expanded classifier are tested on identical rows. The Friday holdout accuracy changed from 99.78% to 99.70%. These are row-level splits with possible session overlap.

| Evaluation group | Eligible rows | Friday-only classifier alerts | Expanded classifier alerts |
|---|---:|---:|---:|
| Monday benign | 518,676 | 860 | 1,347 |
| Wednesday GoldenEye | 10,280 | 0 | 4,713 |
| Wednesday Slowhttptest | 5,491 | 2 | 1,640 |
| Wednesday Heartbleed | 11 | 0 | 0 |

Monday classifier false positives rose from 0.166% to 0.260%. Including outliers, 6,350 Monday rows required review. The extra false positives are a tradeoff for greater sensitivity to DoS. The table counts any non-benign prediction. It does not measure correct attack subtype attribution. The Wednesday attack families above were excluded from fitting, but Wednesday results informed training choices. Independent validation on another network remains outstanding. Neither fitted detector scores nor classifier votes are calibrated probabilities.

Run the five [Jupyter notebooks](notebooks/) in order with Python 3.12 after downloading and training. Install requirements-notebooks.txt and run python -m jupyterlab. Notebook 03 fits in memory. Notebook 05 verifies the locally trained model against the report generation. Only load trusted local model files.

## Passive inputs and limitations

Analyze file accepts classic PCAP 2.4 with Ethernet, a single VLAN tag or raw IP. Limits are 32 MB and 50,000 packets. The reader extracts IPv4 or IPv6 TCP and UDP metadata, initial SYN counts, simple UDP DNS question statistics, TLS record headers and possible QUIC versions. Unsupported records are skipped and counted. Packet lengths are declared IP lengths. Reverse bytes are counted once within a matching second. A missing reverse direction can inflate apparent transfer asymmetry. There is no stream reassembly, decryption, PCAPNG, IPv4 fragment reassembly, IPv6 extension-header traversal, JA4 computation or native NetFlow/IPFIX decoder. Complete TLS ClientHello messages in one record provide a JA3 identifier. Other profiles use coarse record properties or a QUIC version candidate. Rare profiles and repeated sizes can warrant review without proving malware.

Metadata accepts optional protocol, destination_port, syn_count, dns_name, dns_bigrams, tls_profile and gap_ms. A provided DNS name supplies its own length, entropy and distinct bigram count. Device histories cover up to 60 seconds. A busy responsive destination receives less flood weight. Direct evidence of large asymmetric transfers is checked separately from device totals. Six-pattern tests use generated records and controlled address substitutions. They cannot establish real-world detection rates.

For read-only incremental processing, pipe one ordered metadata JSON object per line into python stream.py. A new second, EOF or a one-second wall-clock deadline flushes the batch. The deadline starts after parsing its first record. Detector processing and input queueing add time. Late rows in the current second extend its observations. Older seconds and duplicate IDs within a second are rejected. Alerts go to stdout. The adapter accepts up to 50,000 records per second and carries history across batches. Before each update it evicts stale connections after 300 seconds and devices after 60 seconds, trimming each cache to 100,000 keys. Repeated class/entity alerts have a 300-second cooldown subject to cache eviction. No sensor connection, active packet generation or dashboard history is involved.

For the larger synthetic benchmark run python benchmark.py --background 1000. The same Windows test machine processed 1,607,416 generated records at 109,000 flows/s over 50 unpaced runs. Detection plus alert serialization p50/p95/p99 was 1.90/3.31/4.06 ms per batch. All 150 expected category alerts appeared with zero extras. This excludes GUI, transport and file classification.

## Replay an uploaded file

Analyze a CSV or JSON file, then use its Replay link. The lab selects the latest replayable upload by default. Choose an earlier file by investigation number or reopen it from History. Reports saved before this feature need one fresh upload. The fallback options are the Friday holdout and explicitly generated simulations.

- CIC replay preserves valid input order in up to 32 batches. Activity filters show rows matching the model predictions. A benign classifier result with a novelty flag appears under Baseline outlier. Label columns never select the activity. Include Source IP and Destination IP, Src IP and Dst IP, or source and destination for topology. Without paired IDs the console shows batch counts.
- Metadata replay groups ordered observed seconds into up to 32 frames. The six detectors process the original records before grouping. Filtering selects evidence and preserves surrounding traffic. Inspecting an alert opens its frame. Empty time gaps are compressed.
- The diagram uses up to 12 layout slots, grouping lower-priority endpoints when needed. Every frame counts all alerts and displays up to three examples per class. Filenames, endpoint identifiers, aggregated connections and sample evidence are stored locally with each of the last 100 investigations. Raw files are not stored. A replay uses the predictions saved at upload, so retrain and upload again to compare models.
- GET /api/uploads lists sources. GET /api/replay?scenario=upload&run=1&activity=all&speed=2 streams a saved investigation by ID. Replay does not insert a duplicate investigation.

## Extended classifier and P15 validation plan

1. Freeze a locally trained 2017 baseline. Reproduce it with the standard setup above. Keep a copy in data/baseline.joblib before fitting a candidate.
2. Add passive timing, size, TCP flag, header and window measurements plus packet/byte rates, directional means and shares. Full CIC CSV exports with all 15 optional columns select the 29-feature forest automatically. Eight-field CSVs, JSON, novelty checks and the Friday 2017 demonstration use the original models. An outlier remains a review signal.
3. Train on the 2017 Friday, Wednesday and Monday files plus 15, 16 and 21 February and 2 March 2018. Hold out one in five hashed eight-field profiles together, remove overlap with training before scoring and reserve the original Friday test profiles. Cap repeated profile/family combinations at 20 and sample up to 45,000 benign and 25,000 rows per attack family per file. Sampling uses seed 27. Names, labels, timestamps, addresses and ports are excluded from the predictors.
4. Compare grouped results after removing training overlap. March 2 is now a grouped Bot and benign check. The 2017 baseline may have seen some 2017 grouped rows. Full training-file uploads include seen examples. Use the grouped checks for development and retain new captures for independent tests.
5. Validate the six metadata detectors with the benchmark. See [P15 evidence and video guide](docs/p15-validation.md) for capture checks, measured delays and limitations.

Use the processed CICFlowMeter CSVs from [CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html). Cite Sharafaldin, Lashkari and Ghorbani (2018), Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization, and the [AWS dataset](https://registry.opendata.aws/cse-cic-ids2018/). Run from the project root with a trusted local baseline and the original 2017 CSVs in data. Adjust file paths as needed.

~~~powershell
Copy-Item data/model.joblib data/baseline.joblib
.\.venv\Scripts\python.exe -m training.train_combined "$env:USERPROFILE\Downloads\IDS2018-Friday-full.csv" data/ids18-thursday.csv data/ids18-wednesday.csv data/ids18-bot.csv
Get-Content data/candidate.json
.\.venv\Scripts\python.exe -m training.install_model candidate
~~~

Restore the original model with python -m training.install_model baseline. Restart the server after code changes. The performance endpoint reads the installed model report, with evaluation.json as the offline fallback. Training and inference run locally. The simulated stream benchmark measures detector updates plus alert serialization, excluding browser rendering, network transport and ingestion queues.
