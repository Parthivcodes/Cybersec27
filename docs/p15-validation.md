# SentinelFlow | P15 submission and recording guide

## Two-minute demonstration

- 0:00–0:15. Open the overview. Say "SentinelFlow watches a one-way copy of network traffic. The monitoring process can inspect observed metadata, but cannot query devices, complete handshakes, decrypt content or block traffic."
- 0:15–0:45. Open Replay Console, run the combined scenario at 1×, then switch to 2×. Show the moving flows, expand a detection and point to the entity, timestamp, flow ID, severity, score and measured evidence. Explain that the generated stream is analyzed one second at a time.
- 0:45–1:05. Open Investigations and select Attack.pcap. Show suspicious DNS queries and possible exfiltration review. Compare Normal3.pcap. Say "We look for repeated high-entropy names, unusual record types and unusual volume. A review requires analyst confirmation."
- 1:05–1:30. Show Model Results, scroll to March 2018. Explain "The extended forest identified 58,473 of 58,622 Bot flows in a grouped check from a training day. We keep matching eight-field profiles together. These are benchmark results for this capture." Show the standard and extended models separately.
- 1:30–1:55. Show the sustained result below. Say "Our target was 1,000 records a second. We processed 90,000 records in 90 seconds and emitted all 90 injected flood alerts within 1.02 seconds. Repeated behavior needs time to accumulate."
- 1:55–2:00. Close with the six simulated categories and the need for further independent encrypted-malware and unknown-family evaluation.

## Run locally

Start the project from its root using the prepared Python 3.12 environment. The standard simulated detector runs without downloaded models. Model training steps are in README. Check /api/model for readiness before demonstrating file analysis. Keep model files local and trusted.

~~~powershell
.\.venv\Scripts\python.exe app.py --port 29873 --open
.\.venv\Scripts\python.exe -m validation.sustained
.\.venv\Scripts\python.exe benchmark.py --background 1000
~~~

Run the measurements in another terminal. Replay Console performs incremental detection on simulated traffic. File uploads perform offline inference and replay stored summaries. To feed a separate ordered metadata stream, pipe one JSON object per line into stream.py. Its only output is structured alert JSON on stdout.

## What page two requires

| Requirement | Implementation and evidence |
|---|---|
| Passive input and no decryption | capture.py reads classic PCAP, metadata.py validates simulated data, stream.py reads stdin. No traffic sent to endpoints. TLS record types, complete JA3 client profiles, size sequences, gaps and possible QUIC versions are observed passively. |
| Incremental processing | Detector.update consumes time buckets, retains short traffic history, bounded per-identity windows and a 300-second class/entity cooldown. stream.py flushes on next second, EOF or a one-second wall deadline after parsing the first row. Input queueing and processing add latency. |
| Inference | Six log-scale scoring models fit background and positive reference points on simulated seeds 10–33. The alert threshold is 0.65. These are fitted scores, not calibrated probabilities. The separate 29-feature forest uses 588,381 sampled rows. Novelty review uses Isolation Forest and scaled neighbor distances. |
| Alert output | The stream emits timestamp, flow_id, threat_class, entity, severity, confidence and evidence. Timestamps use simulated seconds. The dashboard shows the same evidence during simulated replay. |
| Sustained target | Windows 11, Intel family 6 model 151, Python 3.12.6. sustained.py paced 90,000 JSON records at 1,000/s in 89.969 s. 90/90 flood alerts, one expected fan-out alert, zero unexpected. Flood p95 and maximum 1.016 s from production to serialized alert including queues, excluding browser transport. This is an observed maximum. |
| Replay throughput | 1,607,416 simulated records across 25 normal and 25 mixed runs, 1,000 background records/tick, 4–8 devices. 118,769/s including generation, detector plus JSON p99 4.55 ms. All six appeared in 25/25 mixed runs, zero normal alerts. Maximum onset delay was six simulated seconds for beaconing, zero for the other five on these seeds. |

## Capture checks and limits

- [CSE-CIC-IDS2018](https://registry.opendata.aws/cse-cic-ids2018/) March 2 is now a development capture. The earlier separate-day model missed all scored Bot rows. After adding March training rows, the grouped evaluation scored 211,618 flows, missed 149 Bot flows and mislabeled 544 benign flows across all classes. The two evaluations have different denominators. The 2018 class label Bot does not establish periodic C2.
- [IoT-23](https://www.stratosphereips.org/datasets-iot23) first 12,000,000 bytes of labeled Zeek logs for captures 7-1, 17-1, 36-1. validate_captures.py discards partial lines, sorts by observation time and matches triggering IDs to labels after detection. Heartbeat-linked alerts appeared in 17 and 36. Capture 7 missed heartbeat and emitted three beacon alerts on benign rows. These are development checks with cooldown, not flow recall. The adapter uses IP byte counts. C&C and scans may coexist.
- [DNS_exfil](https://github.com/cyberjonlab/DNS_exfil) dataset_v1, credited to cyberjonlab, CC BY-NC 4.0. Converted Attack and Normal3 from PCAPNG to classic Ethernet PCAP with dpkt, preserving packet bytes. Attack produced three DNS alerts, three possible DNS transfer reviews and three beacon alerts across 867 supported packets. Normal3 produced zero alerts across 607. DNS transfer reviews use the DNS model score after corroborating high-information names and rare record types. This test informed parser development. Transfer contents are unverified.
- [Zeek traces](https://github.com/zeek/zeek/tree/master/testing/btest/Traces) ssl-and-ssh-using-sslh.pcap and dns-edns-ecs.pcap exercised TLS/JA3 and DNS extraction. Zero alerts on either. These parser checks do not establish encrypted malware recall.
- February 14 CSE-CIC-IDS2018, held out from fitting. validate_unseen.py reports 193,360 FTP brute-force flows assigned existing attack classes. Of 187,589 SSH flows, 269 were classified as attacks, 8,263 sent to novelty review and 179,057 quiet. Among 667,621 valid benign rows, 2,006 were classified as attacks and 55,753 sent to review. Neither brute-force family is a named classifier output. A separate TCP repetition check found 28,517 SSH rows and 10,951 benign rows in repeated groups using unpruned counts. Group review overlaps predictions and cannot be added to detection counts. The UI bounds its counters and can undercount after pruning.
- Independent, malicious TLS/QUIC, non-DNS exfiltration and broader botnet captures remain evaluation gaps. The demonstrated prototype uses simulated traffic as permitted in P15. Avoid claiming production accuracy.
