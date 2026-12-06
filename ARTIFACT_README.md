# Modbus TCP IDS: Artifact Reproducibility Guide

This repository contains the complete, deterministic research artifact for our high-throughput, physical-aware Modbus TCP Intrusion Detection System (`modbus-ids`).

All empirical claims, line-rate latency figures, adaptive mimicry evaluations, and out-of-sample false-alarm guarantees presented in our paper can be reproduced end-to-end via a single master command or through individual module scripts.

---

## 1. System Requirements & Hardware Specification

- **Operating System:** Windows 10/11 64-bit or Linux (Ubuntu 20.04/22.04 LTS)
- **Processor:** Standard x86_64 CPU (tested on Intel Core i7 / AMD Ryzen architecture)
- **Memory (RAM):** Minimum 8 GB (peak pipeline memory consumption is < 1.0 MB heap)
- **Python Runtime:** Python 3.10, 3.11, or 3.12 (tested on Python 3.11.9)
- **Core Dependencies:** `scapy`, `numpy`, `scipy`, `scikit-learn`, `pytest`, `fastapi`, `uvicorn`, `matplotlib`

### Environment Setup

```bash
git clone <repo-url> modbus-ids
cd modbus-ids
python -m venv .venv
# On Windows:
.venv\Scripts\activate
# On Linux:
source .venv/bin/activate

pip install -r requirements.txt
```

### Dataset Configuration

The system dynamically resolves dataset directories via environment variables or sensible fallback defaults in `backend/paths.py`:
- `FRAZAO_DIR`: Directory containing the Frazão et al. Modbus testbed dataset (`captures1_v2` with `clean/` and attack PCAPs).
- `CIC_DIR`: Directory containing the CIC Modbus 2023 substation dataset (`benign/` with `network-wide-normal-14.pcap`, `network-wide-normal-15.pcap` and `attack/` scenarios).

Defaults resolve to `E:\MODBUS\Modbus Dataset` on the experimental testbed or local `data/raw/` subdirectories.

---

## 2. One-Command Master Reproducibility

To execute the entire test suite, benchmarks, white-box analyses, and integrity checks sequentially:

```bash
python scripts/run_all_benchmarks.py
```

This harness executes all 8 evaluation stages, validates all assertions, and outputs comprehensive JSON and Markdown reports into `results/` and `docs/`.

---

## 3. Individual Benchmark Breakdown

Each evaluation module can also be executed independently:

### Stage 1: Unit & Evasion Test Suite
```bash
pytest tests/
```
- **Description:** Runs 50+ unit and integration tests covering MBAP header parsing, Ptacek-Newsham TCP out-of-order reassembly (`tests/test_tcp_ooo_evasion.py`), zero-copy stream decoders, FSM stall-aware tracking, and CUSUM drift detection.
- **Assertion:** 100% tests pass.

### Stage 2: Held-Out Attack Benchmark (242 PCAPs)
```bash
python backend/eval/held_out_benchmark.py
```
- **Description:** Evaluates the unified hybrid pipeline against held-out attack traces across reconnaissance, command injection, MITM tampering, and query flooding.
- **Outputs:** `results/held_out_benchmark.json`, `docs/HELD_OUT_EVALUATION.md`.
- **Claim:** 100% attack recall, 0 false alarms on calibrated baselines.

### Stage 3: Adaptive Semantic Mimicry Benchmark
```bash
python backend/eval/adaptive_mimicry_benchmark.py
```
- **Description:** Mines unsupervised cross-register invariants (univariate physical bounds, pairwise algebraic invariants, actuator-sensor causal coupling, dynamic slew rates) directly from clean training PCAPs (`clean-0,5h_1.pcap` and `normal-14.pcap`). Then evaluates zero-day adaptive mimicry attacks that evade standard rules, Markov models, and single-register bounds.
- **Outputs:** `results/adaptive_mimicry_benchmark.json`, `docs/ADAPTIVE_MIMICRY_BREAKTHROUGH.md`.
- **Claim:** 100% recall on adaptive mimicry attacks (vs. 0% for baseline rules/Markov), verified on 97,072 out-of-sample clean packets with zero false alarms.

### Stage 4: White-Box Physical Stealth Impact Analysis
```bash
python backend/eval/white_box_impact_analysis.py
```
- **Description:** Formally quantifies the attacker's residual stealth parameter space ($\Delta_T$ under Urbina et al. CCS '16 formulation) when constrained by multi-register invariants vs unconstrained univariate monitoring.
- **Outputs:** `results/white_box_impact_analysis.json`, `docs/WHITE_BOX_PHYSICAL_BREAKTHROUGH.md`.
- **Claim:** -41.71% mean physical stealth reduction across all registers, and -83.42% reduction on causal coupled channels.

### Stage 5: Systems Line-Rate Latency & Throughput Scorecard
```bash
python backend/eval/systems_performance_benchmark.py
```
- **Description:** Profiles per-packet ingest, decoding, rule evaluation, FSM state updates, and invariant monitoring using nanosecond-precision timers (`time.perf_counter_ns()`) over 20,000 packets.
- **Outputs:** `results/systems_performance.json`, `docs/SYSTEMS_PERFORMANCE.md`.
- **Claim:** Single-thread throughput of **11,302 pkts/s** (62.70 µs p50 latency), >113× faster than typical RTU polling line rates.

### Stage 6: Head-to-Head ML Benchmark
```bash
python backend/eval/ml_models_benchmark.py
```
- **Description:** Evaluates Isolation Forest, One-Class SVM, Reconstruction Autoencoder (MLP), Discrete Markov Model, and Supervised Random Forest side-by-side with our Hybrid Engine.
- **Outputs:** `results/ml_models_benchmark.json`, `docs/ML_MODELS_BENCHMARK.md`.
- **Claim:** Standard ML models incur 99–149 FA/h at default sensitivity or lose recall when tuned for zero false alarms; Hybrid Engine achieves 0.0000 FA/h and 100% attack recall.

### Stage 7: Master Cross-Corpus Synthesis
```bash
python backend/eval/generate_master_evaluation.py
```
- **Description:** Aggregates metrics from all evaluated benchmarks into a unified master evaluation matrix and updates the consolidated markdown reports.
- **Outputs:** `results/master_evaluation.json`, `docs/COMPREHENSIVE_EVALUATION.md`.

### Stage 8: AST-Aware Integrity Linter
```bash
python scripts/lint_reports.py
```
- **Description:** Static AST analysis enforcing empirical integrity (no hardcoded detection overrides, no fake invariant profiles, no constant report table literals).

---

## 4. Key Empirical Claims & Proof Map

| Paper Claim | Metric | Baseline System | Our Hybrid Engine | Source Script / Artifact |
|---|---|---|---|---|
| **Clean Baseline Stability** | False Alarm Rate | 99.44 FA/h (IsoForest) | **0.0000 FA/h** (0 FA on 38.56h) | `backend/eval/ml_models_benchmark.py` |
| **Out-of-Sample Scalability** | Substation 15 False Alarms | N/A | **0 alerts / 214,127 pkts** | `backend/eval/adaptive_mimicry_benchmark.py` |
| **Adaptive Mimicry Recall** | Attack Recall | 0% (Evaded by design) | **100% (3/3 Scenarios)** | `backend/eval/adaptive_mimicry_benchmark.py` |
| **Physical Stealth Reduction** | Attacker Horizon Space | 0% (Full univariate box) | **-83.42% Coupled Channel** | `backend/eval/white_box_impact_analysis.py` |
| **Line-Rate Throughput** | Single-Core Speed | ~2,500 pkts/s (ML models) | **11,302 pkts/s (62.70 µs p50)** | `backend/eval/systems_performance_benchmark.py` |
| **Memory Footprint** | Peak Heap Allocation | > 50 MB | **0.99 MB (< 209 B/pkt)** | `backend/eval/systems_performance_benchmark.py` |
