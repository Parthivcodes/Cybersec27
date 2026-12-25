<div align="center">

# SentinelFlow

**HACK A THRONE 2027 · P15 · AI-Based Detection of Cyber Threats in Unidirectional IP Traffic**

[Start locally](#start-locally) · [Threat signatures](#threat-signatures) · [Model results](#model-results) · [Verification](#verification) · [Demo script](WALKTHROUGH.md)

![SentinelFlow's orbital landing page](docs/ui/home.jpg)

</div>

What can a security analyst learn from a one-way copy of network traffic? SentinelFlow turns simulated IP flow records into **time-stamped alerts with evidence**. The monitor never probes a device, completes a handshake, sends a mitigation command or decrypts a payload.

## Start locally

For judging, clone the submission branch below using Python 3.12. Both trained models and the browser bundles are included. Analyze file needs the Python dependencies only. Simulation works with the Python standard library.

```sh
git clone --branch integration/cic-ui https://github.com/Parthivcodes/Cybersec27.git
cd Cybersec27
python -m pip install -r requirements.txt
python app.py
```

Open [SentinelFlow](http://127.0.0.1:8787/) or [start the reconnaissance demo](http://127.0.0.1:8787/lab?demo=recon). On Windows, use `py -3.12 app.py` if the default Python command opens the Microsoft Store. The [Windows launcher](Start-SentinelFlow.cmd) expects a working `python` command.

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

See [the upload reliability comparison](RELIABILITY.md) for paired confusion counts, precision, recall, and false positives. No untouched external evaluation remains. The 2017 dashboard metrics apply only to the eight-feature classifier.

Uploads with all 23 fields in [the extended evaluation](extended_evaluation.json) use a separate local classifier trained on both years. Otherwise the original eight-feature classifier is used, with its limitations shown in the report. The same fallback applies if the extended artifact is unavailable or its baseline generation differs. The baseline Isolation Forest still uses eight features. Uploads require whole packet counts and byte lengths. Duration uses whole microseconds. Mean flow inter-arrival time times the number of packet gaps must match duration within 2% plus one microsecond. Inspect the skipped count. A consistently wrong time scale can pass this check.

To reproduce the optional extended fit with the current baseline and local 2017 captures, run `python train_extended.py path/to/2018-folder`. The input folder must contain IDS2018-Friday-full.csv, March-Bot-grouped.csv and SentinelFlow-Friday-2018-grouped.csv. The last file is used only for a whole-file comparison. Training writes data/extended.joblib and extended_evaluation.json. Restart the server after training.

SentinelFlow has two distinct evaluation paths.

| Path | Data | How to interpret it |
| --- | --- | --- |
| Streaming replay | Six simulated threat classes and a normal baseline | Held-out fixture tests check timing, device and evidence. |
| Offline analysis | CIC-IDS2017 Friday captures | The classifier achieved **99.73% accuracy** over 13,197 test rows from the same captures as training. Related sessions may cross the split. |

The Friday evaluation has four represented classes. The fifth training label, DoS, has no Friday ground truth. Isolation Forest also flags unusual rows, including some benign ones. See the [evaluation data](evaluation.json) and [audit limitations](PROJECT_CONTEXT.md) before interpreting results on other networks.

[![Model results with accuracy, macro metrics, confusion matrix and benchmark](docs/ui/model.jpg)](evaluation.json)

<details>
<summary><b>Analyze files and optionally reproduce training</b></summary>

![File upload and the eight required numeric flow fields](docs/ui/analyze.jpg)


For a quick check, open Analyze file after startup. Use the eight numeric fields shown on screen for the baseline or all 23 fields listed in extended_evaluation.json for the extended classifier. The results identify the selected classifier. The baseline bundle also includes the 960-row Friday replay sample.

Only for retraining, run the following in a separate checkout. This overwrites the baseline and changes its generation. Rebuild the extended model afterward to restore the matching pair.

    python download.py
    python analysis_engine.py

The downloader retrieves three Friday CSVs plus Monday and Wednesday CSVs (about 615 MB total, Python 3.12 recommended, SHA-256 checked) from a pinned [community mirror](https://huggingface.co/datasets/c01dsnap/CIC-IDS2017/tree/4e9edfa727f800b6f595bc2ee7420527156562b2). Source credit goes to [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html), I. Sharafaldin, A. H. Lashkari and A. A. Ghorbani, Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization, ICISSP 2018.

Choose Analyze file. Supply a CSV or JSON array of objects with the eight numeric CICFlowMeter fields shown on screen. CIC CSV accepts abbreviated IDS2018 headers and supports up to 400 MB and 1,250,000 records. JSON, passive metadata CSV and classic PCAP remain limited to 32 MB and 50,000 records or packets. Keep original units including microseconds for duration and inter-arrival time. Labels are ignored at inference. Invalid numeric rows are skipped and reported. Use the original flow file for analysis. Saved report JSON is an export from Investigations.

Large CSV uploads use temporary disk space for the file and classify it in batches. Keep the tab open until the report is saved. Allow up to the size of the upload in free temporary disk space per analysis. Use joblib files only from a trusted checkout.

The offline analyzer uses a 64-tree Random Forest with balanced class weights for BENIGN, Bot, DDoS, DoS and PortScan. Isolation Forest estimates unusual behavior against benign training rows at 2% contamination. Outliers can be benign. The six live scenario detectors use the separate streaming models described above.

Friday preprocessing removes repeated feature vectors and conflicting labels, samples up to 25,000 flows per class, and holds out 25% by stratified random split with seed 27. Related sessions may span both splits. The expanded classifier adds Wednesday examples described below. The performance page reports classifier metrics and the benign outlier rate separately.

Training replaces the local model and regenerates evaluation.json. Keep investigation data and uploads local. Use this prototype on localhost for a single user.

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
| Validation | [Tests](tests/test_sentinelflow.py) · [Benchmark](benchmark.py) · [Project context](PROJECT_CONTEXT.md) |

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

GET /api/model returns readiness and the active training generations. Check for ready=true and a nonempty extended generation. GET /api/performance returns the baseline evaluation including the Monday background check.

GET /api/replay?scenario=cic2017&seed=123&speed=4 runs the trained models on 960 held-out Friday records, balanced across four labels and shuffled. Each tick represents 30 flows at a synthetic cadence. The CSV lacks device identity and original timestamps, so these ticks have empty links. Outlier-only alerts have null classifier confidence. The completion event gives correct predictions, total rows, total alert count and the first 30 alerts. This replay is a demonstration subset of the existing holdout.

Simulated replay accepts seed (unsigned 32-bit), duration (24–120 seconds) and background (1–100 flows per second). Blind runs can be reproduced with the same seed and settings. Detection scores are tuned for the default background volume.

Monday validation excludes feature vectors present in Friday training. All remaining Monday labels are benign, so this check measures false alarms only. Outliers are review candidates. The two captures belong to the same research environment.

Completed uploads and replays include run_id. GET /api/history/{id} opens a saved investigation. Append ?download=1 for a JSON attachment. GET /api/analytics aggregates the last 100 runs by type, lists upload label counts and returns a chronological trend. Flagged counts represent unique review rows for uploads and alert events for replays.

## Classifier evidence

For each of the first 30 review examples in a batch, the backend follows each Random Forest decision path. It assigns changes in the predicted class score to the feature at each split, then averages across trees. The baseline plus the signed contributions reconstructs the classifier score. The evidence lists the strongest changes in percentage points for positive predictions. These describe model behavior and do not establish causality. Anomaly-only findings use the normal medians for context.


## Combined replay and metadata files

Double-click Start-SentinelFlow.cmd on Windows. When port 8787 is busy the launcher opens the new version on a free port. Keep the local terminal open. This single-user service stores the last 100 investigations without authentication. Keep it bound to loopback.

Select Combined anomalies and choose 4 to 8 workstations. The replay API accepts scenario=mixed and devices=4..8. On smaller networks several signals can share a device. The count applies to simulations only.

In Analyze file, download the simulated JSON sample and upload it to exercise all six detectors without a trained CIC model. For your own passive metadata supply a CSV or JSON array using the sample schema. Use unique string IDs, integer seconds in ascending order, nonnegative byte counts and request counts, boolean flags, DNS entropy in bits per character and packet size spread in bytes. Use endpoint dns, tls or quic for the corresponding evidence. Beaconing groups by source, destination, service and port. Arbitrary address strings are supported. These conventions require preprocessing with a compatible exporter. The detector groups by second and reports each class once per entity. History retains the first 30 alerts and the total. Never upload sensitive identifiers to a shared instance.

## Training and validation

The expanded model uses 78,589 training rows, including 25,000 benign, 12,000 Hulk and 2,000 Slowloris samples from Wednesday. Both attack families map to DoS. Wednesday rows matching the cleaned Friday feature pool are excluded before sampling. The separate Friday-only comparator and expanded classifier are tested on identical rows. The Friday holdout accuracy changed from 99.78% to 99.73%. These are row-level splits with possible session overlap.

| Evaluation group | Eligible rows | Friday-only classifier alerts | Expanded classifier alerts |
|---|---:|---:|---:|
| Monday benign | 518,676 | 860 | 1,538 |
| Wednesday GoldenEye | 10,280 | 0 | 4,818 |
| Wednesday Slowhttptest | 5,491 | 2 | 786 |
| Wednesday Heartbleed | 11 | 0 | 0 |

Monday classifier false positives rose from 0.166% to 0.297%. Including outliers, 7,562 Monday rows required review. The extra false positives are a tradeoff for greater sensitivity to DoS. The table counts any non-benign prediction. It does not measure correct attack subtype attribution. The Wednesday attack families above were excluded from fitting, but Wednesday results informed training choices. Independent validation on another network remains outstanding. Neither fitted detector scores nor classifier votes are calibrated probabilities.

Run the five [Jupyter notebooks](notebooks/) in order with Python 3.12 after downloading and training. Install requirements-notebooks.txt and run python -m jupyterlab. Notebook 03 fits in memory. Notebook 05 verifies the locally trained model against the report generation. Only load trusted local model files.

## Passive inputs and limitations

Analyze file accepts classic PCAP 2.4 with Ethernet, a single VLAN tag or raw IP. Limits are 32 MB and 50,000 packets. The reader extracts IPv4 or IPv6 TCP and UDP metadata, initial SYN counts, simple UDP DNS question statistics, TLS record headers and possible QUIC versions. Unsupported records are skipped and counted. Packet lengths are declared IP lengths. Reverse bytes are counted once within a matching second. A missing reverse direction can inflate apparent transfer asymmetry. There is no stream reassembly, decryption, PCAPNG, IPv4 fragment reassembly, IPv6 extension-header traversal, JA3/JA4 computation or native NetFlow/IPFIX decoder. TLS and QUIC profiles are coarse record properties. Rare profiles and repeated sizes can warrant review without proving malware.

Metadata accepts optional protocol, destination_port, syn_count, dns_name, dns_bigrams, tls_profile and gap_ms. A provided DNS name supplies its own length, entropy and distinct bigram count. Device histories cover up to 60 seconds. A busy responsive destination receives less flood weight. Direct evidence of large asymmetric transfers is checked separately from device totals. Six-pattern tests use generated records and controlled address substitutions. They cannot establish real-world detection rates.

For read-only incremental processing, pipe one ordered metadata JSON object per line into python stream.py. Each new second flushes the preceding batch. EOF flushes the last batch. Alerts go to stdout. Detector state resets at a second boundary after 50,000 records. No sensor connection, active packet generation or dashboard history is involved.

For the larger synthetic benchmark run python benchmark.py --background 1000. The same Windows test machine processed 1,607,416 generated records at 109,000 flows/s over 50 unpaced runs. Detection plus alert serialization p50/p95/p99 was 1.90/3.31/4.06 ms per batch. All 150 expected category alerts appeared with zero extras. This excludes GUI, transport and file classification.

## Replay an uploaded file

Analyze a CSV or JSON file, then use its Replay link. The lab selects the latest replayable upload by default. Choose an earlier file by investigation number or reopen it from History. Reports saved before this feature need one fresh upload. The fallback options are the Friday holdout and explicitly generated simulations.

- CIC replay preserves valid input order in up to 32 batches. Activity filters show rows matching the model predictions. A benign classifier result with an Isolation Forest flag appears under Baseline outlier. Label columns never select the activity. Include Source IP and Destination IP, Src IP and Dst IP, or source and destination for topology. Without paired IDs the console shows batch counts. For uploads with over 50,000 valid flows, replay tracks the first 64 observed endpoints individually before grouping additional endpoints.
- Metadata replay groups ordered observed seconds into up to 32 frames. The six detectors process the original records before grouping. Filtering selects evidence and preserves surrounding traffic. Inspecting an alert opens its frame. Empty time gaps are compressed.
- The diagram uses up to 12 layout slots, grouping lower-priority endpoints when needed. Every frame counts all alerts and displays up to three examples per class. Filenames, endpoint identifiers, aggregated connections and sample evidence are stored locally with each of the last 100 investigations. Raw files are not stored. A replay uses the predictions saved at upload, so retrain and upload again to compare models.
- GET /api/uploads lists sources. GET /api/replay?scenario=upload&run=1&activity=all&speed=2 streams a saved investigation by ID. Replay does not insert a duplicate investigation.
