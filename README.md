# SentinelFlow

SentinelFlow is a passive network detection prototype for Hackathrone MSU 26–27, problem P15. It replays fictional one-way IP flow metadata, scores detection signals as the replay arrives, and streams structured alerts to a browser dashboard.

## Start the demo

Use Python 3.10 or newer. The simulation uses standard Python. The file analyzer requires the setup below.

    python app.py

Open [the landing page](http://127.0.0.1:8787) and select **Launch console**, or go directly to [the replay console](http://127.0.0.1:8787/lab). Choose **Network reconnaissance**, select **4×**, and press **Start replay**. Workstation 7 is highlighted when the backend sees its destination and service count spike. After completion, choose **Inspect node** to revisit the alert second. The **Normal activity** replay gives you a baseline for comparison.

Drag the topology or focus it and use the arrow keys. Use the zoom controls, Home to reset and Escape to leave the expanded view. The timeline changes the displayed connections while the counters summarize the run. Investigations supports filtering, JSON export and printing. The landing page uses illustrative previews. The console uses replay events. Artwork and the Manrope font are embedded in the stylesheet for offline use. See [the font license](web/Manrope-LICENSE.txt).

Each replay runs for 32 simulated seconds. Multiple replays use independent detector state. The server binds to localhost by default and serves only the dashboard and its API routes.

## Processing pipeline

1. **Read-only replay.** The fixtures produce records with fictional flow identifiers, devices, counts, timing, byte sizes, and DNS or encrypted-session metadata. The application neither generates network traffic for the scenarios nor contacts observed devices.
2. **Feature extraction.** Traffic is processed in one-second batches as it arrives. Most features use the current batch. Beacon detection uses a rolling seven-second history.
3. **Model inference.** Each threat category gets a fitted binary scoring model. Training uses normal replays and labeled positive scenarios across 24 deterministic seeds. A high-background reference and the typical positive peak are fitted in log space. A logistic mapping converts relative distance to a model score. The score is synthetic-data confidence, and the alert threshold is 0.65.
4. **Alert delivery.** A qualifying detection produces one alert per category and entity per replay. Server-Sent Events deliver graph activity, counters, and evidence as the backend processes each batch. The dashboard draws the same activity in a rotatable perspective view.

| Scenario | Evidence displayed |
| --- | --- |
| Traffic flood | Requests per second and distinct sources targeting a service |
| Repeated beaconing | Repeated observations, cadence, and stability of timing and recorded byte sizes |
| Suspicious DNS activity | Query-name length, entropy, and uncommon record-type counts |
| Suspicious encrypted session | Uncommon fingerprint and repeated packet-size metadata from simulated records |
| Network reconnaissance | Count of distinct destination and service pairs |
| Possible data exfiltration | Outbound bytes and outbound-to-inbound ratio |

Alerts contain a replay timestamp in seconds, flow ID, category, entity, severity, model confidence, and the evidence observations used to explain the score. The input reads metadata and performs no payload decryption. Future validation with labeled real-world flow data is required before interpreting these signals as production detection accuracy.

## Verify the implementation

    python -m unittest discover -s tests -v
    python benchmark.py

The automated suite tests 84 held-out replays across seven scenarios, checks alert evidence and time to detection, and verifies the HTTP endpoints and complete event stream. In the positive fixture tests, the detector must identify the expected device and category within six simulated seconds of onset.

The benchmark targets **1,000 flow records per second**. It measures fixture ingestion, feature extraction, scoring, and alert serialization with playback delays disabled. On the development machine, 32,775 records were processed at approximately **100,519 flows/s**, with a **1.01 ms** longest measured processing batch. These are local engine measurements. Browser rendering and network transport are outside this benchmark.

## Repository map

| File | Role |
| --- | --- |
| app.py | Local HTTP server and replay event stream |
| fixtures.py | Labeled simulated flow records |
| detector.py | Feature extraction, model fitting, and alerts |
| benchmark.py | Local throughput and processing latency |
| web/ | Scrollable dashboard and interactive 3D topology |
| tests/ | Held-out detector and HTTP checks |
| WALKTHROUGH.md | Recording script and cues |


## CIC-IDS2017 file analysis

Run from the project directory with Python 3.12. Keep the generated data directory local.

    python -m pip install -r requirements.txt
    python download.py
    python analysis_engine.py
    python app.py --open

The downloader retrieves three Friday CSVs (about 212 MB) from a pinned [community mirror](https://huggingface.co/datasets/c01dsnap/CIC-IDS2017/tree/4e9edfa727f800b6f595bc2ee7420527156562b2). Source credit goes to [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html), I. Sharafaldin, A. H. Lashkari and A. A. Ghorbani, Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization, ICISSP 2018.

Choose Analyze file. Supply a CSV or JSON array of objects with the eight numeric CICFlowMeter fields shown on screen. Keep original units including microseconds for duration and inter-arrival time. The limit is 32 MB and 50,000 records. Labels are ignored at inference. Invalid numeric rows are skipped. Only load locally trained model files.

The offline analyzer uses a 64-tree Random Forest with balanced class weights for BENIGN, Bot, DDoS and PortScan. Isolation Forest estimates unusual behavior against benign training rows at 2% contamination. Outliers can be benign. The six live scenario detectors use the separate streaming models described above.

Training removes repeated feature vectors and conflicting labels, samples up to 25,000 flows per class, and holds out 25% by stratified random split with seed 27. Related sessions may span both splits. Results in evaluation.json describe the same Friday captures. The performance page reports classifier metrics and the benign outlier rate separately.

Blind detection selects a hidden scenario and seed and reveals the scenario after completion. Investigations stores the latest 100 completed run summaries in local SQLite, including up to 30 flagged examples per upload. Print / save PDF expands report details automatically. Run on localhost for single-user use.

## Frontend development

The Python server uses the bundled frontend directly. The landing page and dashboard work without a CDN. Node.js is needed only to rebuild the bundles. Edit the HTML files and the modules in [web/src](web/src). Then run these commands from the project root.

    cd web
    npm ci
    npm run build

The build writes app.js, tools.js, styles.css and THIRD_PARTY.txt under web. Keep those outputs in sync with the source. The Python server has a fixed set of static routes.

Three.js renders the planet, sensor and interactive network with WebGL 2. Motion handles entrances and transitions. The landing page pause control stops ambient motion. Reduced motion follows the browser preference. Without WebGL, a static orbital background and Canvas topology remain available. The sensor is a visual explanation of read-only ingest. Globe paths and preview nodes do not represent observed IP locations. Only the console receives replay events. After playback, select a flow-volume bar to inspect connections and source counts for that second.

The Earth day, night and cloud maps are by [Solar System Scope](https://www.solarsystemscope.com/textures/) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The shader combines and recolors them for the orbital scene. See [library notices](web/THIRD_PARTY.txt) and [Manrope's license](web/Manrope-LICENSE.txt).
