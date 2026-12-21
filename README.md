# NETGUARD — SDN-based DDoS Detection and Mitigation

Track 2 project built with Mininet, Open vSwitch, OpenFlow 1.3, Ryu, scikit-learn and Flask.

> **Safety / scope:** Use only benign traffic for normal-operation demonstrations. Any security testing must remain inside an isolated, instructor-approved virtual lab. This repository does not provide traffic-flood generation instructions.

## Architecture

```text
Mininet hosts and OVS switches
          | OpenFlow 1.3 (TCP 6653)
          v
Ryu controller (LLDP topology, ARP/IP forwarding, 5 s stats polling)
          | six flow features -> StandardScaler -> classifier
          | REST API :8080
          v
Flask proxy :5000 -> HTML/CSS/JavaScript NETGUARD dashboard

Offline data path: scripts/record_dataset.py -> data/dataset.csv -> ml/train_models.py
```

Track2Topo is a four-switch star/tree (`s1` core, `s2` victim, `s3` normal clients, `s4` lab clients). LabTopo is the separate six-switch common-core topology. The controller discovers switches and inter-switch links dynamically.

## Requirements

- Ubuntu 20.04/22.04 recommended; Python 3.9 is the tested compatibility target for Ryu 4.34.
- Mininet, Open vSwitch, `iperf3` (for benign throughput measurements), and Ryu dependencies.
- Python packages in `requirements.txt`.

Install system components using your Ubuntu distribution's package manager, then:

```bash
python3.9 -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Install Mininet and Open vSwitch separately through Ubuntu packages. Verify `sudo mn --test pingall` on a clean Mininet installation before running this controller.

## Configure and run (three terminals)

Run all three services on the same Ubuntu VM for the most reliable demonstration.

**Terminal 1 — Ryu:**

```bash
cd ~/sdn-project
source venv/bin/activate
PYTHONUNBUFFERED=1 PYTHONPATH=. ryu-manager --observe-links --ofp-tcp-listen-port 6653 controller/track2_controller.py 2>&1 | tee ~/sdn-project/logs/ryu_server.log
```

**Terminal 2 — Mininet:**

```bash
cd ~/sdn-project
source venv/bin/activate
sudo PYTHONPATH=. python3 topo/track2_topo.py
sudo env PYTHONPATH="$PWD" /usr/bin/python3 -m topo.lab_topo
```

Wait for `mininet>` and keep the terminal open. Use only normal host connectivity and benign traffic in the demonstration.

**Terminal 3 — Flask:**

```bash
cd ~/sdn-project
source venv/bin/activate
export RYU_CTRL_URL=http://127.0.0.1:8080
python dashboard/app.py
```

Open `http://127.0.0.1:5000`. For a split-machine deployment, set `RYU_CTRL_URL` to the reachable Ryu address before starting Flask. Optional `RYU_TIMEOUT` defaults to 2 seconds. Do not expose the control API to an untrusted network.

## Machine-learning training

Put a labelled CSV at `data/dataset.csv`. Required columns, in this exact order, are:

`packet_rate, byte_rate, flow_count, packets_per_flow, src_ip_entropy, paired_flow_ratio, label`

`label=0` means Normal and `label=1` means Attack. `byte_rate` is measured in **bits per second (bps)** by the controller. `src_ip_entropy` is normalized packet-weighted Shannon entropy in `[0,1]`. `paired_flow_ratio` and all other features must be defined consistently between collection and inference.

```bash
source venv/bin/activate
python3 ml/train_models.py
```

The trainer validates data, compares Random Forest, Extra Trees, RBF-SVM and KNN with repeated stratified cross-validation, writes `results/model_comparison.csv` and `results/confusion_matrices.png`, and exports the selected classifier and its matching scaler to `controller/`. It prefers Random Forest when its mean F1 is within 0.01 of the best candidate to avoid the RBF-SVM's known far-out extrapolation weakness.

**Evaluation limitation:** The supplied CSV does not include capture/session IDs. Random row-wise cross-validation may therefore overestimate generalization if samples from one capture appear in both train and validation folds. Do not present these CV scores as independent test-set performance. Collect multiple independent sessions and add a `capture_id` before making a strong generalization claim.

## Dataset recording

`python scripts/record_dataset.py --help` describes the recorder. Label only traffic whose provenance and scenario are known. Keep raw captures, scenario notes, and label decisions alongside the CSV. Never label ordinary traffic as an attack just to balance classes.

## Experiment data collection

The measurement collector records controller-side observations and host CPU use; it does not generate traffic or trigger mitigation. Use the instructor-approved lab procedure to establish each baseline/mitigated condition, then invoke:

```bash
python scripts/collect_experiment_metrics.py --phase baseline --run-id run01 --duration 60
python scripts/collect_experiment_metrics.py --phase mitigated --run-id run01 --duration 60
python scripts/plot_results.py
# Detection delay analysis (after creating run markers):
python scripts/detection_time.py --markers results/scenario_markers.csv --log logs/ryu_server.log
```

Repeat at least five independent runs per condition. Store externally measured `iperf3` throughput and request-response latency in `results/service_measurements_template.csv`; the collector cannot infer victim service performance without a defined probe. `results/` contains templates only until real measurements are collected. Report mean and standard deviation, not invented values.

## API endpoints

Ryu: `/topology`, `/links`, `/flows`, `/features`, `/attack`, `/round`, `/config` on port 8080. Flask proxies these under `/api/*` on port 5000.

## Troubleshooting and verification

- If `/links` is empty, check that Ryu was started with `--observe-links` and wait for LLDP discovery.
- If model loading reports missing files, run training from the repository root and confirm both `controller/model.pkl` and `controller/scaler.pkl` exist.
- If rate limiting is selected, inspect Ryu logs and OpenFlow error messages. Meter support varies by OVS version/datapath; do not assume a meter was installed merely because the UI accepted the setting.
- `python -m py_compile controller/track2_controller.py dashboard/app.py topo/*.py ml/train_models.py scripts/*.py` checks syntax only; it does not validate Mininet or OpenFlow runtime behavior.

## Submission evidence still to collect

Include actual Wireshark OpenFlow handshake screenshots, independent repeated-run CSV measurements, baseline/mitigated victim throughput and latency, controller CPU measurements, and a record of the Ubuntu/OVS/Ryu versions used. The report must distinguish implemented code, offline tests, and tests performed in the live Mininet VM.

## Clearing Cache
sudo mn -c
sudo pkill -9 -f hping3; sudo pkill -9 -f iperf3; sudo pkill -9 -f ryu-manager

## C4
`Terminal 1` Run ryu
`Terminal 2` Run Mininet: sudo -E env PATH="$PATH" PYTHONPATH="$PWD" python3 -m topo.lab_topo
`On Terminal 2`
mininet> pingall
mininet> h6 iperf3 -s -D
mininet> h1 iperf3 -c 10.0.0.6 -u -b 20M -t 20   `5 Times`
mininet> h1 iperf3 -c 10.0.0.6 -u -b 50M -t 20   `5 Times`
mininet> h1 iperf3 -c 10.0.0.6 -u -b 80M -t 20   `5 Times`
`On Terminal 3`
curl -s http://127.0.0.1:8080/links | python3 -m json.tool
watch -n 2 "curl -s http://127.0.0.1:8080/links | python3 -m json.tool"    `Watch it while running the commands in terminal 2`
**or**
python3 scripts/c4_record.py --target 20 --run 1    `record saved at c4_monitoring.csv`

**Final Calculations**
python3 scripts/c4_record.py --summary

## E2
**SYN Flood (TCP port 8000):**
a1 hping3 -S -p 8000 -i u1000 10.0.0.100 > /dev/null 2>&1 &
a2 hping3 -S -p 8000 -i u1000 10.0.0.100 > /dev/null 2>&1 &
a3 hping3 -S -p 8000 -i u1000 10.0.0.100 > /dev/null 2>&1 &

a1 hping3 -S -p 8000 -i u1000 10.0.0.100 > /dev/null 2>&1 &
a2 hping3 -S -p 8000 -i u1000 10.0.0.100 > /dev/null 2>&1 &
a3 hping3 -S -p 8000 -i u1000 10.0.0.100 > /dev/null 2>&1 &
**UDP Flood (UDP port 5001):**
a1 hping3 --udp -p 5001 -i u1000 10.0.0.100 > /dev/null 2>&1 &
a2 hping3 --udp -p 5001 -i u1000 10.0.0.100 > /dev/null 2>&1 &
a3 hping3 --udp -p 5001 -i u1000 10.0.0.100 > /dev/null 2>&1 &
**ICMP Flood:**
a1 hping3 --icmp -i u1000 10.0.0.100 > /dev/null 2>&1 &
a2 hping3 --icmp -i u1000 10.0.0.100 > /dev/null 2>&1 &
a3 hping3 --icmp -i u1000 10.0.0.100 > /dev/null 2>&1 &
**Stop the Attack Cleanly (After Detection)**
mininet> a1 pkill hping3; a2 pkill hping3; a3 pkill hping3

**Avoiding Manual Delaying**
`On Terminal 2`
px import time; f=open("results/scenario_markers.csv","a"); f.write(f"run01,{time.time():.6f}\n"); f.close(); a1.cmd("hping3 -S -p 8000 -i u1000 10.0.0.100 > /dev/null 2>&1 &"); a2.cmd("hping3 --udp -p 5001 -i u1000 10.0.0.100 > /dev/null 2>&1 &"); a3.cmd("hping3 --icmp -i u1000 10.0.0.100 > /dev/null 2>&1 &")

py [h.cmd("pkill hping3") for h in (a1, a2, a3)]

**Final Calculations**
python3 scripts/detection_time.py --markers results/scenario_markers.csv

## E3
**Mininet Terminal**
mininet> v1 python3 -m http.server 8000 &
mininet> v1 iperf3 -s -D
mininet> c1 ping -c 2 10.0.0.100
mininet> c1 curl -s -o /dev/null -w "%{http_code}\n" http://10.0.0.100:8000/

**Calrification**
c1 ping -c 2 10.0.0.100 → 0% packet loss confirms that Ryu discovered the topology and installed routing rules so normal client c1 can reach victim server v1.
c1 curl ... http://10.0.0.100:8000/ → 200 confirms that the HTTP server you started on v1 is alive and replying to requests.

## E4
**Initial Set up**
mininet> v1 python3 -m http.server 8000 > /dev/null 2>&1 &
mininet> v1 iperf3 -s -D

**Launching and recording**
ubuntu$ sudo ./venv/bin/python scripts/e4_e5_scripts.py --normal --run01    `Change run01-run05 / --normal / --baseline / --mitigated`



