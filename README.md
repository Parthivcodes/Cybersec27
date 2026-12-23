# SentinelFlow

SentinelFlow is a passive network detection prototype for Hackathrone MSU 26–27, problem P15. It replays fictional one-way IP flow metadata, scores detection signals as the replay arrives, and streams structured alerts to a browser dashboard.

## Start the demo

Use Python 3.10 or newer. SentinelFlow uses the Python standard library and has no package-install step, external feed, cloud service, or API key.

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
