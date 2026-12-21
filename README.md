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
PYTHONUNBUFFERED=1 PYTHONPATH=. ryu-manager --observe-links --ofp-tcp-listen-port 6653 controller/track2_controller.py 2>&1 | tee ~/sdn-project/logs/ryu_server_log
```

**Terminal 2 — Mininet:**

```bash
cd ~/sdn-project
source venv/bin/activate
sudo -E env PATH="$PATH" PYTHONPATH="$PWD" python3 -m topo.track2_topo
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
python ml/train_models.py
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
