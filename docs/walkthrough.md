# SentinelFlow walkthrough

Target length is about 2 minutes. Before recording, run **python app.py**, open **http://127.0.0.1:8787**, and set the replay speed to **4×** once in the console. Have a second terminal ready with **python benchmark.py**.

| Time | On screen | Say |
| --- | --- | --- |
| 0:00–0:20 | Scroll from Earth through the sensor to the scenario explorer. Select Launch console. | “This is SentinelFlow, our solution to Hackathrone problem P15. Imagine a network monitoring system that receives only a one-way copy of traffic. It can observe what is happening and alert an analyst. Our project shows how to detect suspicious activity from flow metadata alone.” |
| 0:20–0:40 | Choose Normal activity and press Start replay. Point to the increasing flow count, then stop the replay. | “This is a simulation of a small network. Each record contains details like which devices exchanged traffic, when it happened, and how much data moved. As the flow counter rises, the system evaluates new records continuously.” |
| 0:40–1:12 | Choose Network reconnaissance. Press Start replay and rotate the map. Wait for Workstation 7 to highlight. | “Now we’ll replay a scenario where Workstation 7 suddenly contacts many different destinations and services. Watch this device light up. The backend raised an alert during the replay and the dashboard highlighted the affected workstation.” |
| 1:12–1:36 | Select the red volume bar, then Inspect node. Point to the observed destination and service count, score, timestamp, and flow ID. | “Here’s the evidence behind the alert. We can see the unusual destination and service count, when the alert fired, and the flow record that contributed to it. The confidence score comes from a model fitted on labeled simulations.” |
| 1:36–2:02 | Show the scenario menu, then the benchmark result. | “The prototype covers six detection categories, including traffic floods, repeated beaconing, and possible data exfiltration. Here’s our local engine benchmark against a target of one thousand flow records per second. The source repository includes the simulator, the dashboard, and tests on held-out scenarios.” |

For a quick full run, record the normal replay for a few seconds before stopping it. When recording the benchmark, read the number shown in your terminal.

## Optional demonstration of file analysis

After completing the dataset setup, choose Blind detection and start a 4× replay. Show the revealed scenario alongside the alert evidence. Then open Analyze file and submit a small compatible CSV. Explain that this separate classifier learned four labels from the Friday captures. Expand a flagged row, show the normal medians, then open Investigations to revisit the run. Finish on Model results and mention that the test records came from the same captures as the training data.
