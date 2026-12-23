<div align="center">

<img src="assets/netguard-hero.svg" alt="NETGUARD — SDN-Based DDoS Detection and Mitigation" width="100%"/>

<br/>

[![Python 3.9](https://img.shields.io/badge/Python-3.9-3776AB?style=for-the-badge&logo=python&logoColor=white)](requirements.txt)
[![OpenFlow 1.3](https://img.shields.io/badge/OpenFlow-1.3-2dd4bf?style=for-the-badge&logo=linux&logoColor=white)](controller/track2_controller.py)
[![Ryu SDN](https://img.shields.io/badge/Ryu_Controller-4.34-10b981?style=for-the-badge)](controller/track2_controller.py)
[![Mininet & OVS](https://img.shields.io/badge/Mininet-Open_vSwitch-0f766e?style=for-the-badge)](topo/track2_topo.py)
[![Scikit-Learn](https://img.shields.io/badge/Scikit--Learn-1.6.1-F7931E?style=for-the-badge&logo=scikitlearn&logoColor=white)](ml/train_models.py)
[![Flask Dashboard](https://img.shields.io/badge/Flask_UI-3.1.3-15181a?style=for-the-badge&logo=flask&logoColor=10b981)](dashboard/app.py)

**[Live Simulation](#live-simulation)** •
**[Architecture](#architecture)** •
**[Topologies](#topologies)** •
**[ML Pipeline](#ml-pipeline)** •
**[Benchmarks](#benchmarks)** •
**[Dashboard & API](#dashboard-api)** •
**[Quick Start](#quick-start)** •
**[Lab Runbooks](#lab-runbooks)**

</div>

---

**NETGUARD** is a closed-loop **Software-Defined Networking (SDN) DDoS Detection and Automated Ingress Mitigation** platform built with **Mininet**, **Open vSwitch (OVS)**, **OpenFlow 1.3**, **Ryu**, **scikit-learn**, and **Flask**. It continuously polls switch/flow telemetry, extracts six behavioral flow features per polling round, classifies traffic with a trained **Random Forest** detector, and enforces surgical **OpenFlow Priority-100 Hard-Drop** or **Per-Source Meter Rate-Limiting** rules directly at the attacker's ingress switch—preserving 100% of benign client goodput.

> [!IMPORTANT]
> **Safety & Lab Scope:** Use only benign traffic for normal-operation demonstrations. All security and flood-mitigation experiments must remain strictly inside an isolated, instructor-approved virtual lab VM. Never expose the controller REST API (`:8080`) or dashboard proxy (`:5000`) to an untrusted network.

---

<a id="live-simulation"></a>
## ⚡ Live Packet-Flow & Mitigation Simulation

<div align="center">
  <img src="assets/live-ddos-simulation.svg" alt="Animated SDN Closed-Loop DDoS Detection and Edge Mitigation" width="100%"/>
</div>

### How Closed-Loop Defense Works
1. **Dynamic Discovery & Shortest-Path Routing:** Ryu discovers switches and inter-switch links dynamically via **LLDP** (`--observe-links`), learns host locations via proxy ARP/IP inspection, and installs shortest-path **NetworkX Dijkstra** forwarding rules (`priority=20`, `idle_timeout=30s`).
2. **Periodic OpenFlow Telemetry (`10s` Rounds):** Every polling cycle, Ryu queries `OFPPortStatsRequest` and `OFPFlowStatsRequest` across datapaths to compute per-link utilization and per-destination traffic rates without per-packet controller bottlenecks.
3. **6-Feature ML Classification:** Flow statistics toward the protected victim (`10.0.0.100`) are transformed into a 6-dimensional vector, normalized with `StandardScaler`, and scored by the exported **Random Forest** model (`controller/model.pkl`).
4. **Surgical Source Attribution & Ingress Enforcement:** When `pred == 1` (Attack), NETGUARD ranks contributors by packet rate, selects sources contributing `>= 5%` (`MIN_SOURCE_SHARE`) until `95%` (`ATTACK_COVERAGE`) of flood volume is accounted for, and installs `priority=100` **Hard Drop** (`instructions=[]`) or **OpenFlow Meter** (`OFPMeterBandDrop`) rules right at each attacker's **ingress switch** (`s4`)—keeping core links (`s1–s2`) congestion-free for normal clients (`c1–c4`).
5. **Automatic Recovery:** After **3 consecutive clean rounds** (`CLEAN_PERIODS_TO_UNBLOCK = 3`), Ryu automatically removes mitigation flow rules (`OFPFC_DELETE_STRICT`) and meters.

---

<a id="architecture"></a>
## 🏗 System Architecture & Control Loop

### Full-Stack Architecture

```mermaid
flowchart TB
    subgraph Offline["Offline ML Pipeline"]
        REC["scripts/record_dataset.py"] --> CSV["data/dataset.csv (180 labelled rounds)"]
        CSV --> TRN["ml/train_models.py (Repeated Stratified CV)"]
        TRN --> PKL["controller/model.pkl + scaler.pkl"]
    end

    subgraph AppPlane["Application & Visualization Plane"]
        UI["NETGUARD Web Dashboard (HTML / CSS / Canvas / SVG)"]
        FLASK["Flask Reverse Proxy (:5000 /api/*)"]
        UI <-->|"HTTP JSON Poll"| FLASK
    end

    subgraph CtrlPlane["SDN Control Plane — Ryu Controller (:6653 / :8080)"]
        TOPO["LLDP Discovery & NetworkX Dijkstra Graph"]
        POLL["10s OpenFlow Port & Flow Stats Poller"]
        FEAT["6-Feature Extractor (controller/feature_math.py)"]
        CLF["StandardScaler + Random Forest Classifier"]
        MIT["Source Attribution (>=5% share, 95% cov) & Edge Enforcer"]

        POLL --> FEAT --> CLF --> MIT
    end

    subgraph DataPlane["Data Plane — Mininet + Open vSwitch (100 Mbps, 2ms)"]
        S3["s3 (Normal Ingress OVS)"]
        S4["s4 (Attacker Ingress OVS)"]
        S1["s1 (Core OVS Switch)"]
        S2["s2 (Victim Access OVS)"]
        C["Normal Clients c1..c4 (10.0.0.1-4)"] --> S3 --> S1
        A["Lab Attack Hosts a1..a3 (10.0.0.11-13)"] --> S4 -.->|"Dropped / Metered @ Edge"| S1
        S1 --> S2 --> V["Victim Server v1 (10.0.0.100)"]
    end

    PKL -.->|"joblib.load()"| CLF
    FLASK <-->|"REST JSON (:8080)"| CtrlPlane
    DataPlane -->|"OpenFlow 1.3 StatsReply & PacketIn"| POLL
    DataPlane -->|"LLDP / ARP"| TOPO
    TOPO -->|"OFPFlowMod (prio=20 route)"| DataPlane
    MIT ==>|"OFPFlowMod / OFPMeterMod (prio=100 @ s4)"| S4
```

### Detection, Mitigation & Auto-Unblock Sequence

```mermaid
sequenceDiagram
    autonumber
    participant Att as Attackers (a1..a3)
    participant S4 as Ingress OVS (s4)
    participant S2 as Victim OVS (s2)
    participant Ryu as Ryu + Random Forest
    participant UI as Flask Dashboard (:5000)

    Att->>S4: High-rate SYN / UDP / ICMP Flood -> 10.0.0.100
    S4->>S2: Flood traverses s4 -> s1 -> s2 (initial round)
    loop Every 10s Polling Round
        Ryu->>S2: OFPFlowStatsRequest & OFPPortStatsRequest
        S2-->>Ryu: Byte / Packet / Flow Counters
        Ryu->>Ryu: Compute 6 Features -> StandardScaler -> RF.predict()
    end
    Note over Ryu: pred == 1 (Attack Detected in ~7.41s mean)
    Ryu->>Ryu: Rank sources (share >= 5%, cumulative >= 95%)
    Ryu->>S4: OFPFlowMod (priority=100, ipv4_src=a1..a3, DROP or Meter)
    Note over S4: Attack packets dropped at ingress s4! Core s1->s2 freed.
    UI->>Ryu: GET /attack, /flows, /features, /links
    Ryu-->>UI: Active alert + blocked_sources + 50 Mbps victim goodput
    loop 3 Consecutive Clean Rounds
        Ryu->>Ryu: pred == 0 -> clean_periods += 1
    end
    Ryu->>S4: OFPFlowMod (OFPFC_DELETE_STRICT, priority=100)
    Note over S4: Auto-unblocked cleanly
```

---

<a id="topologies"></a>
## 🌐 Network Topologies

NETGUARD ships with two Mininet topologies in `topo/`, dynamically discovered by the controller without hardcoded switch IDs:

```mermaid
flowchart LR
    subgraph T2["Track2Topo (topo/track2_topo.py) — 4-Switch DDoS Testbed"]
        direction LR
        c14["c1..c4 (10.0.0.1 - 10.0.0.4)"] --- s3["s3 (Clients OVS)"]
        a13["a1..a3 (10.0.0.11 - 10.0.0.13)"] --- s4["s4 (Lab Ingress OVS)"]
        s3 ---|"100M / 2ms"| s1["s1 (Core OVS)"]
        s4 ---|"100M / 2ms"| s1
        s1 ---|"100M / 2ms"| s2["s2 (Victim OVS)"]
        s2 --- v1["v1 (10.0.0.100)"]
    end

    subgraph LT["LabTopo (topo/lab_topo.py) — 6-Switch Mesh Core (C4 Telemetry)"]
        direction TB
        ls1["s1 (h1)"] --- ls2["s2 (h2)"] --- ls3["s3 (h3)"]
        ls1 --- ls4["s4 (h4)"] --- ls5["s5 (h5)"] --- ls6["s6 (h6)"]
        ls2 --- ls5
        ls3 --- ls6
    end
```

| Topology | Module | Switches & Links | Hosts & Addressing | Primary Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **`Track2Topo`** | `topo/track2_topo.py` | `s1` (core), `s2`, `s3`, `s4` (`100 Mbps`, `2 ms`) | `v1` (`10.0.0.100`), `c1–c4` (`10.0.0.1–4`), `a1–a3` (`10.0.0.11–13`) | End-to-end ML DDoS detection, source attribution & edge mitigation (`E2`, `E3`, `E4/E5`) |
| **`LabTopo`** | `topo/lab_topo.py` | `s1–s6` mesh (`7` inter-switch `100 Mbps`, `2 ms` links) | `h1–h6` (`10.0.0.1–6`, one host per switch) | Multi-hop Dijkstra routing & link-utilization telemetry validation (`C4`) |

---

<a id="ml-pipeline"></a>
## 🧠 Machine Learning & 6-Feature Engineering

Put a labelled CSV at `data/dataset.csv` with the exact column order below (`label=0` for **Normal**, `label=1` for **Attack**):

| # | Feature Name | Unit / Range | Behavioral Intuition | Normal Traffic | DDoS Flood |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 1 | `packet_rate` | `packets / s` | Aggregate inbound packet rate toward destination IP | Low – Moderate | **Extreme Spike** |
| 2 | `byte_rate` | `bits / s (bps)` | Aggregate inbound bit rate measured by controller | Proportional to payload | **High / Saturated** |
| 3 | `flow_count` | `count` | Distinct active `(src_ip, dst_ip)` flows in window | Few steady client flows | **Elevated multi-host** |
| 4 | `packets_per_flow` | `pkts / flow` | Concentration of packets per active source flow | Balanced burstiness | **High flood density** |
| 5 | `src_ip_entropy` | `[0.0, 1.0]` | Normalized packet-weighted Shannon entropy across sources | Low / Variable | **High (distributed flood)** |
| 6 | `paired_flow_ratio` | `[0.0, 1.0]` | Fraction of inbound flows with matching bidirectional reply flow | **High (`~1.0`, two-way TCP/HTTP)** | **Near `0.0` (one-way flood)** |

### Training & Model Selection

```bash
source venv/bin/activate
python3 ml/train_models.py
```

The training pipeline (`ml/train_models.py`) validates feature schema, evaluates **Random Forest**, **Extra Trees**, **SVM (RBF)**, and **KNN (`k=5`)** via repeated stratified cross-validation, writes `results/model_comparison.csv` and `results/confusion_matrices.png`, and exports `controller/model.pkl` + `controller/scaler.pkl`.

- **Why Random Forest is Selected:** The selector prefers **Random Forest** whenever its mean F1 is within `0.01–0.02` of the top candidate (`98.89% F1`, `0.00%` out-of-fold FPR) to avoid RBF-SVM's well-known far-out extrapolation weakness when live flood intensities exceed training-set magnitudes.

<div align="center">
  <img src="results/confusion_matrices.png" alt="Confusion Matrices Across Candidate Classifiers" width="95%"/>
</div>

> [!NOTE]
> **Evaluation Limitation:** `data/dataset.csv` (`180` rows) does not include session/capture IDs. Row-wise stratified cross-validation can overestimate generalization if samples from the same capture appear in both train and validation folds. Treat CV scores as model-selection benchmarks rather than independent session generalization claims; include `capture_id` grouping across multiple sessions for stricter external validation.

---

<a id="benchmarks"></a>
## 📊 Experimental Benchmarks & Graphs

<div align="center">
  <img src="assets/performance-graphs.svg" alt="NETGUARD Experimental Benchmark Graphs" width="100%"/>
</div>

### Summary of Recorded Lab Results (`results/*.csv`)

| Experiment | Condition / Metric | Recorded Result (`n = 5` runs) | Key Takeaway |
| :--- | :--- | :--- | :--- |
| **E4 / E5 Goodput** | Normal → Unmitigated DDoS → **NETGUARD** | `50.00 Mbps` → `0.93 Mbps` → **`50.04 Mbps`** | **100% victim goodput restored** (prevents `98.1%` collapse) |
| **E4 / E5 Latency** | HTTP Response Time (Normal / Baseline / Mitigated) | `39.4 ms` / `1,718.1 ms` (timeouts) / **`424.8 ms` mean (`43.9 ms` med)** | **96.3% median HTTP latency reduction** under active flood |
| **E2 Detection** | Attack Start → Controller Alarm & Mitigation | **`7.41 s ± 1.92 s`** (`min 4.63 s`, `max 9.66 s`) | Detected within **1 polling cycle (`10 s`)** across all 5 runs |
| **E3 Reliability** | Live Benign Mixed Traffic (`5 × 60 s`, `59` rounds) | **`0.00%` False-Positive Rate** (`0` false alarms) | Zero legitimate clients disrupted or misclassified |
| **C4 Telemetry** | `iperf3` Ground Truth (`20M` / `50M`) vs Ryu `/links` | `20.58 Mbps` (`2.90%` err) / `51.42 Mbps` (`2.85%` err) | Sub-`3%` OpenFlow port-counter utilization error |
| **CPU Overhead** | Ryu Controller Process CPU Utilization | `0.13%` (normal) / `0.42%` (flood) / **`0.16%` (mitigated)** | Edge drop eliminates Packet-In & stats churn |

---

<a id="dashboard-api"></a>
## 🖥 Web Dashboard & REST API

<div align="center">
  <img src="assets/dashboard-preview.svg" alt="NETGUARD Web Dashboard Preview" width="100%"/>
</div>

Flask (`dashboard/app.py` on `:5000`) serves the dark-emerald **NETGUARD Dashboard** and proxies requests to Ryu's WSGI REST server (`:8080`):

| Ryu Endpoint (`:8080`) | Flask Proxy (`:5000`) | Method | Description |
| :--- | :--- | :---: | :--- |
| `/topology` | `/api/topology` | `GET` | Discovered OpenFlow switches (`s1..sN`) and learned hosts (`ip`, `mac`, `switch`, `port`) |
| `/links` | `/api/links` | `GET` | Inter-switch links with live normalized utilization (`0.0 – 1.0`) |
| `/flows` | `/api/flows` | `GET` | Active, Idle, and Stale IP flows with real-time `pps` and `Mbps` |
| `/features` | `/api/features` | `GET` | Latest 6-feature vector per destination IP for live inspection |
| `/round` | `/api/round` | `GET` | Current telemetry round counter and polling period (`10.0 s`) |
| `/attack` | `/api/attack` | `GET` | Attack state, ML confidence, alarm stats, `blocked_sources`, and active mode |
| `/config` | `/api/config` | `POST` | Atomically toggle `detection_enabled`, `mitigation_enabled`, and `rate_limit_pps` (`0` = Hard Drop, `>0` = Meter PPS) |

---

## 📁 Repository Structure

```text
NETGUARD/
├── assets/                          # Animated SVG banners, topology simulation & benchmark graphs
├── controller/
│   ├── track2_controller.py         # Ryu OpenFlow 1.3 SDN controller, ML detector, edge mitigator & REST API
│   ├── feature_math.py              # Normalized packet-weighted Shannon entropy helper
│   ├── model.pkl                    # Exported Random Forest classifier
│   └── scaler.pkl                   # Exported StandardScaler fitted on training features
├── dashboard/
│   ├── app.py                       # Flask reverse proxy (:5000 -> Ryu :8080) & web server
│   ├── templates/index.html         # Single-page real-time NETGUARD monitoring UI
│   └── static/                      # Dark-charcoal + emerald CSS theme & live topology/chart JS
├── topo/
│   ├── track2_topo.py               # 4-switch DDoS testbed (v1, c1-c4, a1-a3)
│   ├── lab_topo.py                  # 6-switch mesh topology for C4 link telemetry tests
│   └── netbuild.py                  # Mininet OVS + remote controller builder
├── ml/
│   └── train_models.py              # Repeated stratified CV benchmark & model/scaler exporter
├── data/
│   └── dataset.csv                  # Labelled 6-feature SDN traffic dataset (180 rows)
├── scripts/                         # Dataset recorder & automated C4 / E2 / E3 / E4-E5 measurement scripts
├── results/                         # Recorded CSV metrics, summaries & confusion matrix plots
├── docs/                            # Technical report PDF & presentation deck
└── tests/
    └── test_feature_math.py         # Unit tests for entropy & feature calculations
```

---

<a id="quick-start"></a>
## 🚀 Installation & Quick Start

### Requirements
- **OS & Python:** Ubuntu 20.04 / 22.04 VM recommended; **Python 3.9** (tested compatibility target for `ryu==4.34` and `eventlet==0.30.2`).
- **System Packages:** Mininet, Open vSwitch (`openvswitch-switch`), and `iperf3`.

```bash
python3.9 -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Verify your clean Mininet + OVS installation before launching NETGUARD:

```bash
sudo mn --test pingall
```

### Launch in Three Terminals (Same Ubuntu VM)

**Terminal 1 — Start Ryu SDN Controller (`:6653` OpenFlow, `:8080` REST):**

```bash
cd ~/sdn-project
source venv/bin/activate
PYTHONUNBUFFERED=1 PYTHONPATH=. ryu-manager --observe-links --ofp-tcp-listen-port 6653 controller/track2_controller.py 2>&1 | tee ~/sdn-project/logs/ryu_server.log
```

**Terminal 2 — Start Mininet Topology (`Track2Topo` or `LabTopo`):**

```bash
cd ~/sdn-project
source venv/bin/activate
# For DDoS detection & mitigation (Track2Topo):
sudo PYTHONPATH=. python3 topo/track2_topo.py

# Or for 6-switch C4 link monitoring (LabTopo):
sudo env PYTHONPATH="$PWD" /usr/bin/python3 -m topo.lab_topo
```

Wait for `mininet>` and keep the terminal open.

**Terminal 3 — Start Flask NETGUARD Dashboard (`:5000`):**

```bash
cd ~/sdn-project
source venv/bin/activate
export RYU_CTRL_URL=http://127.0.0.1:8080
python dashboard/app.py
```

Open **`http://127.0.0.1:5000`** in your browser (`RYU_TIMEOUT` defaults to `2` seconds; set `RYU_CTRL_URL` if running split-machine on a private lab network).

---

<a id="lab-runbooks"></a>
## 🧪 Lab Experiment Runbooks (`C4` • `E2` • `E3` • `E4`)

### Resetting & Clearing Lab State
Run between experiments to clear stale OVS bridges, background traffic generators, and controller processes:

```bash
sudo mn -c
sudo pkill -9 -f hping3; sudo pkill -9 -f iperf3; sudo pkill -9 -f ryu-manager
```

<details open>
<summary><b>1. Experiment C4 — Link Utilization Accuracy (LabTopo)</b></summary>

1. **Terminal 1:** Start Ryu controller.
2. **Terminal 2:** Launch `LabTopo`:
   ```bash
   sudo -E env PATH="$PATH" PYTHONPATH="$PWD" python3 -m topo.lab_topo
   ```
3. Inside `mininet>`, test connectivity and run `iperf3` UDP targets (`5` runs each at `20M`, `50M`, `80M`):
   ```text
   mininet> pingall
   mininet> h6 iperf3 -s -D
   mininet> h1 iperf3 -c 10.0.0.6 -u -b 20M -t 20
   mininet> h1 iperf3 -c 10.0.0.6 -u -b 50M -t 20
   mininet> h1 iperf3 -c 10.0.0.6 -u -b 80M -t 20
   ```
4. **Terminal 3:** Watch live link telemetry or record structured runs to `results/c4_monitoring.csv`:
   ```bash
   curl -s http://127.0.0.1:8080/links | python3 -m json.tool
   watch -n 2 "curl -s http://127.0.0.1:8080/links | python3 -m json.tool"

   # Automated recording & summary:
   python3 scripts/c4_record.py --target 20 --run 1
   python3 scripts/c4_record.py --summary
   ```
</details>

<details>
<summary><b>2. Experiment E2 — Multi-Vector Flood Detection Latency (Isolated Lab Only)</b></summary>

Inside `mininet>` on `Track2Topo` (isolated lab VM only):

```text
# Optional individual flood vectors toward victim 10.0.0.100:
# SYN Flood (TCP port 8000):
a1 hping3 -S -p 8000 -i u1000 10.0.0.100 > /dev/null 2>&1 &
a2 hping3 -S -p 8000 -i u1000 10.0.0.100 > /dev/null 2>&1 &
a3 hping3 -S -p 8000 -i u1000 10.0.0.100 > /dev/null 2>&1 &

# UDP Flood (UDP port 5001):
a1 hping3 --udp -p 5001 -i u1000 10.0.0.100 > /dev/null 2>&1 &
a2 hping3 --udp -p 5001 -i u1000 10.0.0.100 > /dev/null 2>&1 &
a3 hping3 --udp -p 5001 -i u1000 10.0.0.100 > /dev/null 2>&1 &

# ICMP Flood:
a1 hping3 --icmp -i u1000 10.0.0.100 > /dev/null 2>&1 &
a2 hping3 --icmp -i u1000 10.0.0.100 > /dev/null 2>&1 &
a3 hping3 --icmp -i u1000 10.0.0.100 > /dev/null 2>&1 &

# Stop cleanly after detection:
mininet> a1 pkill hping3; a2 pkill hping3; a3 pkill hping3
```

**Zero-Delay Timestamped Marker Launch (avoids manual typing lag):**

```text
mininet> px import time; f=open("results/scenario_markers.csv","a"); f.write(f"run01,{time.time():.6f}\n"); f.close(); a1.cmd("hping3 -S -p 8000 -i u1000 10.0.0.100 > /dev/null 2>&1 &"); a2.cmd("hping3 --udp -p 5001 -i u1000 10.0.0.100 > /dev/null 2>&1 &"); a3.cmd("hping3 --icmp -i u1000 10.0.0.100 > /dev/null 2>&1 &")

mininet> py [h.cmd("pkill hping3") for h in (a1, a2, a3)]
```

Compute exact detection latency statistics from `logs/ryu_server.log`:

```bash
python3 scripts/detection_time.py --markers results/scenario_markers.csv --log logs/ryu_server.log
```
</details>

<details>
<summary><b>3. Experiment E3 — Normal Service Verification & False-Positive Rate</b></summary>

Start HTTP and `iperf3` services on victim `v1` and verify reachability from normal client `c1`:

```text
mininet> v1 python3 -m http.server 8000 &
mininet> v1 iperf3 -s -D
mininet> c1 ping -c 2 10.0.0.100
mininet> c1 curl -s -o /dev/null -w "%{http_code}\n" http://10.0.0.100:8000/
```

- `0% packet loss` confirms LLDP topology discovery and Dijkstra flow installation between `c1` and `v1`.
- `200` confirms the victim HTTP service on `10.0.0.100:8000` is healthy and responding.
</details>

<details>
<summary><b>4. Experiment E4 / E5 — Victim Throughput, Latency & Controller CPU Collection</b></summary>

1. **Initial Setup in `mininet>`:**
   ```text
   mininet> v1 python3 -m http.server 8000 > /dev/null 2>&1 &
   mininet> v1 iperf3 -s -D
   ```
2. **Automated Phase Measurement (`run01`–`run05` across `--normal`, `--baseline`, `--mitigated`):**
   ```bash
   sudo ./venv/bin/python scripts/e4_e5_scripts.py --normal --run01
   ```
3. **Controller-Side Metrics & Plotting Helpers:**
   ```bash
   python scripts/collect_experiment_metrics.py --phase baseline --run-id run01 --duration 60
   python scripts/collect_experiment_metrics.py --phase mitigated --run-id run01 --duration 60
   python scripts/plot_results.py
   ```
   *(Dataset recording helper: `python scripts/record_dataset.py --help` — label only traffic with known provenance and scenario notes.)*
</details>

---

## 🛠 Troubleshooting & Verification

> [!TIP]
> - **`/links` is empty:** Confirm Ryu was launched with `--observe-links` and allow ~3–5 seconds for LLDP discovery.
> - **Missing ML pickles:** Run `python3 ml/train_models.py` from the repo root and confirm both `controller/model.pkl` and `controller/scaler.pkl` exist.
> - **Rate-Limiting (`OFPMeterMod`) support:** Meter table support depends on your OVS datapath/kernel version; inspect `logs/ryu_server.log` for OpenFlow error messages rather than assuming meter installation from UI state alone.
> - **Quick Syntax Check:**
>   ```bash
>   python -m py_compile controller/track2_controller.py dashboard/app.py topo/*.py ml/train_models.py scripts/*.py
>   ```
> - **Evidence Checklist for Lab Reports:** Include Wireshark OpenFlow handshake captures, repeated-run CSVs (`n >= 5` with mean & std), victim goodput/latency across phases, controller CPU overhead, and exact Ubuntu / OVS / Ryu versions.
