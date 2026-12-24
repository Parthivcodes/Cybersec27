# SentinelFlow | HACK A THRONE 2027

**P15 — AI-Based Detection of Cyber Threats in Unidirectional IP Traffic**

This records the initial audit of [Cybersec27](https://github.com/Parthivcodes/Cybersec27) on 23 December 2026 and subsequent changes. Refresh measurements and decisions as the project changes.

## UI phase after the audit

The team approved frontend implementation and deferred backend and model changes. The original audit below describes commit 15cbd66. The second UI pass followed the supplied DarkMoon recording, especially the device transition at 10–17 seconds and analyst workspace around 70–95 seconds. SentinelFlow uses its own one-way sensor, Earth scene and data views. No video frames are embedded.

The current interface uses Three.js, Motion for JavaScript and esbuild. Edit web/src and the two HTML entry points. Run npm ci and npm run build from web to regenerate app.js, tools.js, styles.css and notices. Keep all generated outputs alongside the sources because Python serves only the original static routes. The 3D flight and scenario previews are illustrations. The /lab view and /#console use the existing event stream. Chart bars and the timeline inspect per-second links held in memory. History stores summaries. Model results include a dated benchmark. See README.md for fallbacks and licensing.
## UI refinement on 24 December 2026

The orbital introduction stays intact. The threat explorer and four-stage pipeline use the shared Canvas illustration renderer in web/src/scenes.js. The console uses a Three.js device map with animated packet trails and a Canvas fallback. Motion respects the reduced-motion setting. The frame slider, chart and device inspector share the selected batch. Reports use the server's existing metadata and the benchmark cards retain their recorded dates. The bundled CSS now includes web/src/studio.css.

The README gallery uses screenshots of the local demo and an animated capture of the signature canvas in docs/ui. Keep sample data fictional or public when refreshing these assets. No private screen recording, upload, database or trained artifact belongs in the gallery.

## Sources and decisions

The separately supplied Downloads copy of P15.pdf matched the archived brief byte for byte by SHA-256 (`1EF266363D8267C3D3712FDC33EE714A9C48FDCB3508A08EF56D232C59846FC5`).

- The team chose P15 and the existing SentinelFlow name. Work in the Git clone named Cybersec27. The earlier Cybersec27-main folder was a ZIP copy. NetSentinel AI was an early suggestion.
- The official brief was read directly from `Problem Statements/P15.pdf` in the attached ZIP. No PDF was present in the checkout. Registration rules and deadlines remain unverified.
- The brief takes precedence over earlier suggestions. The user confirmed [DarkMoon](https://www.dark-moon.org/) as primary visual inspiration and [Awwwards](https://www.awwwards.com/) as the broader reference. Preserve teammates' work. No redesign, core edits, commits or pushes were authorized for this audit.

## What P15 requires

Build a working source prototype that incrementally ingests simulated IP traffic, extracts features, runs inference and displays labelled alerts with severity, confidence and evidence. Document models, features, training and validation. Demonstrate a defined processing rate and bounded alert latency.

The monitoring enclave only receives a copy. It may observe both directions of an exchange already present in that copy. It cannot query either endpoint, complete handshakes, probe, block or send mitigation commands back. Never decrypt payloads. Keep setup downloads separate from monitoring. PCAP, NetFlow, IPFIX and sFlow are examples of passive sources. The brief permits simulation and specifies no minimum numeric rate.

| Threat in the brief | Existing replay evidence | Coverage still to demonstrate |
| --- | --- | --- |
| Volumetric and protocol DDoS | Request rate weighted by distinct sources | Source IP entropy, SYN, UDP amplification and spoofed-source cases, benign bursts |
| Botnet C2 | Gap and byte variation for repeated external observations | Multiple destinations, jitter and longer periods. Seven seconds and four observations constrain cadence. Same-second pairs overwrite earlier sizes. |
| DGA and DNS tunnelling | Provided length, entropy, rare type and volume | Derive statistics from passive DNS metadata, add n-grams and distinguish subtypes from benign long names |
| Encrypted malware | Supplied fingerprint rarity, repeated sizes and spread | TLS/QUIC fingerprint and timing series, missing fields and benign lookalikes. No proof of malware from rarity alone. |
| Reconnaissance and scans | Unique destination/service pairs per second | Separate host and port fan-out, slower scans and normal discovery |
| Exfiltration | Outbound volume and byte ratio | Sustained changes by entity, legitimate backups and unavailable reverse counters |

## Architecture at 15cbd66

The clean checkout had 19 tracked files, four commits credited to Parthiv Nanavati and one local branch, main, tracking origin/main. GitHub advertised the same main SHA and no other heads. No tags, stash, CI workflow or dependency lockfile were found. Local core.autocrlf resolves to true. Generated data, joblib models, SQLite, virtual environments and Python caches are ignored.

1. **Replay.** fixtures.py creates 32 one-second batches from seeded fictional metadata. app.py fits detector.py at startup using 24 seeds (10–33). Each category uses a single engineered statistic, the 99th percentile of normal values and median positive peak in log space, then a sigmoid and a 0.65 threshold. Scores have no probability calibration. Most features use one batch. Beaconing uses seven. Severity is fixed by class. Each detector suppresses repeated class/entity pairs for the run.
2. **Delivery.** Python ThreadingHTTPServer binds to 127.0.0.1:8787 by default. GET /api/replay sends SSE tick and complete events at 1×, 2× or 4× with up to eight simultaneous streams. Standard seed 404, blind randomized with reveal at completion. GET /api/scenarios provides labels and nodes. Alerts include relative timestamp, flow_id, threat_class, label, entity, severity, confidence and evidence. Aggregate facts can describe many records while the ID points to one example. IDs repeat across runs.
3. **Offline ML.** download.py fetches three Friday CIC-IDS2017 CSVs from a revision-pinned community mirror. analysis_engine.py cleans eight numeric duration, inter-arrival, packet count, total length and maximum length fields. It removes duplicates and conflicting vectors, caps each class at 25,000 and uses a stratified 75/25 split with seed 27. A balanced 64-tree Random Forest predicts BENIGN, Bot, DDoS and PortScan. Isolation Forest learns benign behavior at 2% contamination. Either a non-benign prediction or an outlier flags a row. Median deviations provide context, not model attribution.
4. **Analysis and storage.** POST /api/analyze accepts CSV or JSON arrays up to 32,000,000 bytes and 50,000 rows. Invalid numeric rows are skipped. Results include counts and the first 30 flagged examples. history_store.py keeps up to 100 completed summaries in runs.sqlite for GET /api/history. GET /api/performance serves evaluation.json independently of model availability. GET /api/health only confirms the server responds.
5. **Browser.** web/index.html and app.js share the landing page and console at / and /lab. Canvas 2D projects 13 fixed 3D points with pointer rotation, reset, aggregated links and highlights. web/tools.html and tools.js implement /analyze, /history and /performance with expandable evidence, confusion matrix and browser printing. styles.css provides responsive layouts, focus styles and reduced-motion scrolling. No frontend build is required.

## Verification record

Tests ran on Windows in a temporary Git archive with CPython 3.12.6, scikit-learn 1.6.1, pandas 3.1.2, numpy 2.5.5 and joblib 1.6.0. The default python command opened the Store alias error, so the Windows launcher would also need a working interpreter on PATH. The installed 3.12 interpreter via uv worked. No model, database or data was installed in the shared checkout.

| Check | Observed result |
| --- | --- |
| unittest discovery | 4/4 passed in 3.509 s. 84 synthetic replays across seeds 400–411, expected class/entity and evidence within six simulated seconds of onset, HTTP errors, scenario list and complete recon stream with sleeps mocked. |
| benchmark.py, three runs | 32,775 records each. 172,455 / 192,234 / 175,458 flows/s. Longest timed batches 0.91 / 0.41 / 0.98 ms respectively. All passed the team's 1,000 flows/s engine target. |
| Additional normal replays | With fresh detectors on seeds 700–799, zero runs alerted at each of 14 and 100 background flows per second. On seeds 700–709, 10/10 alerted at each of 500 and 1,000. Seed 700 raised flood alerts against all three background destinations at both higher loads. |
| Browser and HTTP | Headless Chrome on port 18787 completed normal with zero alerts, each named threat with one matching alert and one blind reveal. Health, history, performance and both JS syntax checks passed. At 375 px all four pages fit the document width. Keyboard, print fidelity and sustained frame rate still need review. |
| File analysis | Downloaded 212,346,752 bytes and retrained locally. Parsed evaluation JSON matched the tracked report exactly. First 200 DDoS-file rows using only the eight features were accepted as JSON and CSV. Browser CSV showed 40 flagged. This sample tests integration only. |

The benchmark runs ten unpaced recon fixtures with 100 background records per simulated second. Average time includes generation, detection and alert serialization. Batch timing starts after generation. Neither measures startup, SSE, storage, browser paint, file inference or sustained delivery. The latency assertion measures simulated time from onset. No end-to-end latency bound has been established.

### Model evidence

39,589 training and 13,197 test rows produced 99.78% accuracy, 98.59% macro precision, 99.43% macro recall and 98.99% macro F1. Full matrix and per-class metrics are in [evaluation.json](evaluation.json). Bot has only 297 test examples and PortScan 400 against 6,250 each for BENIGN and DDoS.

| Held-out benign rows flagged | Count out of 6,250 | Rate |
| --- | ---: | ---: |
| Classifier alone | 18 | 0.288% |
| Isolation Forest alone | 112 | 1.792% |
| Combined upload rule, measured on the reproduced split | 130 | 2.080% |

An outlier is a review signal. Related sessions may cross the split, and sampling changes prevalence. These numbers apply only to the same Friday captures. They do not measure six-class streaming accuracy or generalization. A capture split may omit entire classes, so show class support and collect independent examples where needed.

## Product direction from the earlier conversation

Aim for an original cinematic product introduction and a related analyst workspace. The earlier discussion also mentioned [DarkMoon's demo](https://demo.dark-moon.org/), [CYBEROO](https://cyberoo.com/), [OPORA](https://www.reutamsellem.com/works/opora), [Bolster Signals](https://www.schemadesign.com/work/bolster-signals/) and [Vireon](https://dribbble.com/shots/27742713-AI-Cybersecurity-Threat-Intelligence-Dashboard). These are references, with no commitment to copy layouts or adopt a framework.

- Introduce the one-way constraint, six categories, pipeline, measured capabilities and a direct demo entry. Use strong type, restrained cyan and violet accents, clear severity cues and purposeful motion. Earlier suggested tokens were #05070D, #0D111C, #00E5FF, #8B5CF6 and #F1F5F9 with #FF365E, #FF8A00, #FACC15 and #00D68F for status. Validate contrast before adoption.
- Keep the analyst workflow readable during replay. Connect traffic trends, selectable topology, alerts, evidence, history, model results, benchmarks and reports. Provide keyboard and reduced-motion alternatives. Existing rotation is pointer-only and the graph has no node inspection or equivalent textual link view.
- Earlier ideas included Three.js, GSAP, React/TypeScript, FastAPI, WebSockets, XGBoost and SHAP. None was selected. Start from the working Python, SSE, SQLite and browser stack. Prototype isolated enhancements and justify migration with measured benefits.
- The earlier sequence was audit, validation, design system, landing page, dashboard, detector improvements, ML validation, optimization and demo preparation. The findings below move reliability earlier. This is a proposal pending approval.

## Prioritized roadmap

1. **P0 — Establish a reliable baseline.** Add the high-load benign cases as regression tests alongside positives at varied loads. Normalize by observed baseline and entity, then retest on fresh seeds. Report false alarms by load and recall by class. Benchmark mixed traffic at 1,000 flows/s sustained for a proposed five minutes. Record queue depth, losses, p50/p95/p99 and maximum times from input through alert display. Separate evidence collection time from the proposed sub-second processing goal after sufficient evidence.
2. **P0 — Make the demo reproducible.** Document a verified Windows interpreter path and environment, lock tested dependencies, verify dataset integrity, associate model and report versions and expose file readiness. Add a small compatible demonstration file and an offline rehearsal. Test cold startup, missing model, invalid inputs, limits, blind completion, cancellation, simultaneous clients, history retention and persistence failures in CI. Isolate tests from actual SQLite history.
3. **P1 — Strengthen passive detection.** Define a timestamped metadata contract and independent incremental replay reader. Preserve existing fixtures as a baseline. Add evidence and difficult benign cases from the table, including concurrent events and missing fields. Include run IDs, time units, model versions, evidence windows and representative flow references. Bound duplicate suppression for long streams.
4. **P1 — Validate ML independently.** Group by session/time or independent captures, document unavailable classes and compare against a simple baseline. Publish per-class metrics, confusion matrices, combined review burden and score calibration. Only deploy a trained model into streaming after demonstrating feature availability, quality and latency parity. Keep anomaly flags distinct.
5. **P2 — Design and implement after sign-off.** Agree on typography, navigation, motion and accessibility. Prototype the landing experience and an interactive topology linked to evidence. Measure frame time on demo hardware, retain a lightweight fallback and test mobile, keyboard, interrupted streams and print output. Preserve routes and data contracts.
6. **P3 — Prepare judging materials.** Update README.md and WALKTHROUGH.md with an architecture diagram, experiment conditions, limitations and a timed demo covering normal, positive, blind and file paths. Rehearse without internet and keep a backup recording.

Operational limits include local single-user storage, no access controls for shared deployment, per-request model loading, full JSON parsing before row checks and no upload concurrency bound. Keep the service local. Tests and training write files beside the code or in the current directory. Run them in a disposable copy when preserving prior results.

## CIC integration · 24 December 2026

Merged UI 52566c6 with backend 67ab675. The lab offers CIC-IDS2017 replay when /api/model reports a compatible local model. Its 960 records are an intentionally balanced Friday holdout sample. Ticks use an artificial clock and lack device IDs. History distinguishes total alerts from the first 30 examples. The performance page includes Monday benign validation (860 classifier false positives across 521,116 rows after removing training overlaps). Desktop and narrow browser checks covered replay, uploads, history and results with replay delays disabled.

The analysis endpoint returns baseline_score and signed contributions for each included example. The existing evidence panel displays the strongest classifier contributions. An isolated nine-test run verified score reconstruction, CSV/JSON equivalence, streamed results, HTTP behavior, simulation and history retention.

Lab replay accepts scenario=mixed and devices=4..8 (default 8). Only simulation uses workstation IDs. The orbit image is hidden until a renderer failure. Verified in Chrome with blocked app.js, WebGL enabled and disabled, and at widths 390/900/1280.

Updated 24 December 2026. POST /api/analyze accepts ordered metadata with the second field, using GET /api/metadata-sample for the simulated schema. This path runs the six fixture-trained detectors. CIC files retain the eight-feature classifier. Two concurrent uploads are allowed. Compressed static assets are cached by modification time. Wednesday adds separate review rates for unfamiliar labels, including 1/5790 Slowloris detections. The 50-run synthetic benchmark processed 167,382 flows at 109,789/s with zero missing or unexpected alerts. Twelve tests passed against isolated history. Chrome verified normal and fallback rendering, upload, history and performance. Keep deployment local to protect single-user history.

Upload replay, 24 December 2026. The lab defaults to the latest retained snapshot. SQLite stores aggregate frames atomically with each new upload and expires them with the history record. CIC files use predicted class filters and file-order batches. Ordered metadata preserves alert time and full traffic context. Missing IDs show counts instead of simulated topology. Explicit simulations choose a fresh seed unless provided. Fourteen automated tests passed. Chrome verified 110 and 19 row CSVs, PortScan filtering, six metadata findings and single-class filtering with WebGL enabled and disabled.

Address independence verified with IPv4 and IPv6 substitutions across all six generated patterns. Optional protocol, destination port, SYN count, DNS name and TLS timing metadata feed per-investigation detectors. Periodicity uses up to eight observations over 300 seconds. Device trends use up to 60 active seconds. Scores remain uncalibrated. New pattern tests passed.

24 December 2026 validation. Expanded model fed57712e8674bbaa2e1c06baee60198 trains on 78,589 Friday and Wednesday examples. Friday accuracy is 99.73% and Monday classifier false positives increased to 1,538/518,676. See README and evaluation.json for reserved-family comparisons. Classic passive PCAP upload and a JSON Lines stdin adapter are supported. Six fitted detectors remain distinct from the five classifier labels. Chrome exercised PCAP, JSON, CSV, blind replay and the five-class report at desktop and mobile sizes. The isolated suite passed 24 tests. Both benchmark workloads returned 150 expected alerts with zero extras. All five notebooks executed their cells.

## P15 local acceptance update

The local model generation 470bcf55101e4e3c95280b54220be177 uses novelty.py and a depth-18 Random Forest. See README for validation. Friday accuracy moved from 99.73% to 99.70%. PortScan recall moved from 98.75% to 97.00%, Bot from 99.33% to 98.65%. Wednesday results informed development. Only 42/5,736 SSH-Patator rows on the separate Tuesday capture were flagged. Avoid universal detection claims.

The Windows launcher prefers .venv. The generated model stays ignored. CIC examples retain optional timestamps and identifiers. Metadata uses timed JSON Lines flushing, expiring state and review severity for ambiguous periodic or bulk transfers. Complete single-record TLS ClientHellos support JA3. The console shows class counts when no paired endpoint identities exist.

Isolated testing passed 30/30 tests. A warm idle stream flushed at 1.0004 seconds before EOF. Windows 11, i5-12450HX, Python 3.12.6, 25 normal and 25 mixed runs per workload with 4 to 8 devices. At 100 background records/tick, 167,382 flows in 3.798 s gave 44,069/s, p99 3.07 ms. At 1,000 background records/tick, 1,607,416 in 23.112 s gave 69,550/s, p99 7.36 ms. Zero missing or unexpected alerts. Throughput includes generation, p99 covers batch detection and JSON only. Unpaced runs exclude HTTP, UI and CIC inference. Chrome verified PCAP and CSV uploads, upload replay, blind stop/restart and reveal, holdout, history and model metrics.
