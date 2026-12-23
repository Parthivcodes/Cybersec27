# SentinelFlow

SentinelFlow is a passive network detection prototype for Hackathrone MSU 26–27, problem P15. It replays fictional one-way IP flow metadata, scores detection signals as the replay arrives, and streams structured alerts to a browser dashboard.

## Start the demo

Use Python 3.10 or newer. The simulation uses standard Python. The file analyzer requires the setup below.

    python app.py

Open [http://127.0.0.1:8787](http://127.0.0.1:8787). Choose **Network reconnaissance**, select **4×**, and press **Start replay**. Workstation 7 is highlighted when the backend sees its destination and service count spike. Open the alert to see the observations that produced it. The **Normal activity** replay gives you a baseline for comparison.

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

The downloader retrieves three Friday CSVs and one Monday validation CSV (about 389 MB total) from a pinned [community mirror](https://huggingface.co/datasets/c01dsnap/CIC-IDS2017/tree/4e9edfa727f800b6f595bc2ee7420527156562b2). Source credit goes to [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html), I. Sharafaldin, A. H. Lashkari and A. A. Ghorbani, Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization, ICISSP 2018.

Choose Analyze file. Supply a CSV or JSON array of objects with the eight numeric CICFlowMeter fields shown on screen. Keep original units including microseconds for duration and inter-arrival time. The limit is 32 MB and 50,000 records. Labels are ignored at inference. Invalid numeric rows are skipped. Only load locally trained model files.

The offline analyzer uses a 64-tree Random Forest with balanced class weights for BENIGN, Bot, DDoS and PortScan. Isolation Forest estimates unusual behavior against benign training rows at 2% contamination. Outliers can be benign. The six live scenario detectors use the separate streaming models described above.

Training removes repeated feature vectors and conflicting labels, samples up to 25,000 flows per class, and holds out 25% by stratified random split with seed 27. Related sessions may span both splits. Results in evaluation.json describe the same Friday captures. The performance page reports classifier metrics and the benign outlier rate separately.

Blind detection selects a hidden scenario and seed and reveals the scenario after completion. Investigations stores the latest 100 completed run summaries in local SQLite, including up to 30 flagged examples per upload. Open details before printing to PDF. Run on localhost for single-user use.


### Backend integration

GET /api/model returns readiness and the active training generation. GET /api/performance returns the exported evaluation including the Monday background check. A fresh clone needs the training step to enable inference.

GET /api/replay?scenario=cic2017&seed=123&speed=4 runs the trained models on 960 held-out Friday records, balanced across four labels and shuffled. Each tick represents 30 flows at a synthetic cadence. The CSV lacks device identity and original timestamps, so these ticks have empty links. Outlier-only alerts have null classifier confidence. The completion event gives correct predictions, total rows, total alert count and the first 30 alerts. This replay is a demonstration subset of the existing holdout.

Simulated replay accepts seed (unsigned 32-bit), duration (24–120 seconds) and background (1–100 flows per second). Blind runs can be reproduced with the same seed and settings. Detection scores are tuned for the default background volume.

Monday validation excludes feature vectors present in Friday training. All remaining Monday labels are benign, so this check measures false alarms only. Outliers are review candidates. The two captures belong to the same research environment.

Completed uploads and replays include run_id. GET /api/history/{id} opens a saved investigation. Append ?download=1 for a JSON attachment. GET /api/analytics aggregates the last 100 runs by type, lists upload label counts and returns a chronological trend. Flagged counts represent unique review rows for uploads and alert events for replays.
