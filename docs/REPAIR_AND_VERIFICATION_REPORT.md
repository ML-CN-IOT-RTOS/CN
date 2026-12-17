# Repair and Verification Report

**Scope:** Static repair of the supplied Track 2 repository and offline checks in the available Python environment.

## Repairs implemented

- Replaced the source-key-count entropy calculation with normalized packet-rate-weighted Shannon entropy; added pure-function unit tests.
- Restricted flow-stat accounting to the learned source ingress switch. Transit counters are no longer merged with `max()`. Counter baselines are reset when a mitigation rule is installed or removed.
- Added a dedicated cookie to route entries, route idle expiry, and cookie-scoped route flushing after link deletion.
- Added loop-free unknown-target ARP discovery by flooding only to known host-facing ports, not inter-switch links.
- Installed downstream route entries before ingress entries.
- Added OpenFlow error logging to expose rejected flow/meter operations.
- Made `/links` return discovered graph edges immediately with zero utilization before the first port-stat sample.
- Bounded dashboard display caches to the most recent 60 seconds.
- Made Flask's Ryu URL configurable through `RYU_CTRL_URL`, added a localhost default, a configurable timeout, and HTTP connection pooling.
- Corrected the dashboard bit-rate unit label, rate-limit default, confidence display, and support for six-switch topology layouts.
- Rebuilt the ML training pipeline to compare Random Forest, Extra Trees, RBF-SVM and KNN with repeated stratified CV, export a classifier/scaler pair, save numeric comparison metrics and confusion matrices, and report an out-of-fold false-positive rate.
- Added passive measurement collection, detection-log timing analysis, plotting, result templates, requirements, `.gitignore`, README, and report template.

## Offline verification performed

- `python -m py_compile controller/track2_controller.py dashboard/app.py topo/*.py ml/train_models.py scripts/*.py` — passed.
- `node --check dashboard/static/js/dashboard.js` — passed.
- `python -m unittest tests.test_feature_math` — run separately; see package verification notes.
- `python ml/train_models.py` — completed against the repository's 180-row `data/dataset.csv` (90 Normal / 90 Attack); exported Random Forest classifier and matching StandardScaler. Repeated-CV mean F1: Extra Trees 1.0000, RBF-SVM 1.0000, Random Forest 0.9889, KNN 0.9787. The selection rule prefers Random Forest when within 0.02 F1 of the top score; selected Random Forest. Out-of-fold false-positive rates: Extra Trees 0.0000, RBF-SVM 0.0222, Random Forest 0.0000, KNN 0.0444. Results are in `results/model_comparison.csv`.
- Serialized model/scaler load and one-row six-feature inference — passed; output shape `(1, 6)`, class order `[0, 1]`.
- Four synthetic feature-vector sanity probes — Random Forest predicted Attack for high-rate multi-source, single-source, and skewed multi-source vectors, and Normal for a low-rate single-source vector. These are implementation sanity probes, not measured traffic results or proof of generalization.
- The supplied CSV is balanced (90 normal / 90 attack) but has no capture/session identifier. Its CV metrics are not independent test results and likely overstate generalization if rows are correlated.

## Not verified in this environment

Ryu, Flask, Mininet, Open vSwitch and a Linux network namespace environment are not installed in the execution container. Therefore no claim is made that live controller startup, ARP cold-start, `pingall`, flow counters, meter installation, mitigation effectiveness, topology discovery, or browser-to-Flask integration passed. Meter support is intentionally not assumed: OVS datapath support must be confirmed on the target Ubuntu VM by inspecting OpenFlow error logs and meter tables.

## Remaining data collection

The experiment scripts are collectors/analysers, not attack generators. Actual monitoring error, false-positive rate on independent benign sessions, detection delay, victim throughput and response time, Ryu CPU use, and at least five repeated-run mean ± standard deviation still require measurements in the isolated instructor-approved Mininet environment. No result placeholders have been filled with fabricated measurements.
