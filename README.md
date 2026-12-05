# DiodeGuard
## AI-Based Cyber Threat Detection in Unidirectional IP Traffic

DiodeGuard is a streaming Network Intrusion Detection System (NIDS) built in Python. It ingests passive IP traffic through a simulated one-way data diode and detects, classifies, and scores cyber threats in near real time, with zero return path and no payload decryption.

---

## 1. Pipeline Architecture

```text
UNB Dataset Stream (PCAP / Flow Records)
         |
         v
1. Read-Only Diode Replay        (Abhinav — src/ingest/)
         |
         v
2. 5s Sliding-Window Extractor   (Sathwik — src/features/)
         |
         v
3. Hybrid ML & Entropy Engine    (Sathwik — src/models/)
         |
         v
4. Streaming CLI Orchestrator    (Davis — src/main.py)
         |
         v
5. Standardized Alert Logger    (Davis — src/alerts/)
         |
         v
6. Live Monitoring Dashboard    (Davis — src/dashboard/)
```

## 2. Project Directory Structure

```text
diode-guard/
├── requirements.txt
├── README.md
├── data/                         # Local UNB datasets (gitignored)
├── docs/
│   └── model_report.md           # [SATHWIK]
├── src/
│   ├── main.py                   # [DAVIS] CLI & pipeline orchestration
│   ├── ingest/
│   │   └── diode_replay.py       # [ABHINAV]
│   ├── features/
│   │   ├── schema.py             # LOCKED CONTRACT
│   │   └── window_extractor.py   # [SATHWIK]
│   ├── models/
│   │   ├── train_classifiers.py  # [SATHWIK]
│   │   └── inference_engine.py   # [SATHWIK]
│   ├── alerts/
│   │   └── alert_schema.py       # LOCKED CONTRACT [DAVIS]
│   └── dashboard/
│       └── app.py                # [DAVIS] Streamlit dashboard
└── tests/
    └── # Unit and end-to-end streaming tests
```

## 3. Getting Started

### 3.1 Clone the Repository and Switch to Dev

Accept the GitHub collaborator invitation first. Then execute these commands in PowerShell:

```powershell
cd ~\projects
git clone https://github.com/davisjjohney/diode-guard.git
cd diode-guard
git checkout dev
```

### 3.2 Switch to Your Feature Branch

Never commit directly to `main` or `dev`. Work only on your assigned feature branch.

**Abhinav — Diode Ingest**

```powershell
git checkout feat/ingest
```

**Sathwik — Features & ML Engine**

```powershell
git checkout feat/ml-engine
```

### 3.3 Set Up the Virtual Environment

Ensure Python 3.10 or later is installed.

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 3.4 Run the Demo

Open two separate PowerShell terminals. Activate the virtual environment in both.

**Terminal 1 — Start the alert stream**

```powershell
python -m src.main --demo --rate 3
```

**Terminal 2 — Launch the dashboard**

```powershell
streamlit run src/dashboard/app.py
```

**Dataset requirement:** All datasets must be downloaded exclusively from the University of New Brunswick (UNB) dataset repository:

https://www.unb.ca/cic/datasets/

Place downloaded datasets inside `data/`. This directory is gitignored to prevent large PCAP and CSV files from being committed.

---

## 4. Track Deliverables and Testing

### 4.1 Abhinav — Track 1: Diode Ingest

**Directory:** `src/ingest/`

**File to create:** `diode_replay.py`

**Contract used:** `src/features/schema.py` (`WindowFeatureVector`)

**Deliverables:**

1. Replay selected UNB datasets (CIC-DDoS2019, CIC-IDS2017, CIC-Bell-DNS2021) over a strictly one-way local UDP socket (`127.0.0.1:9999`).
2. Ensure there is no application-level return channel from the receiver to the sender.
3. Normalize timestamps across datasets so that mixed normal and attack traffic can be replayed smoothly in near real time.
4. Measure and log sustained ingestion throughput:
   - Flows per second (flows/sec).
   - Packets per second (packets/sec).
   - Megabits per second (Mbps).

**Independent testing:**

- Run `src.main` in one terminal to listen on `udp://127.0.0.1:9999`.
- Run `diode_replay.py` in a second terminal.
- Verify that packets arrive correctly without errors.

### 4.2 Sathwik — Track 2: Features & ML Engine

**Directories:** `src/features/`, `src/models/`, `docs/`

**Files to create:**

- `src/features/window_extractor.py`
- `src/models/train_classifiers.py`
- `src/models/inference_engine.py`
- `docs/model_report.md`

**Contracts used:**

- `src/features/schema.py`
- `src/alerts/alert_schema.py` (`ThreatAlert`)

**Deliverables:**

1. Extract passive network features using 5-second sliding windows:
   - `packet_rate_pps`
   - `syn_ack_ratio`
   - `src_ip_entropy`
   - `dst_port_fanout`
   - `iat_cv`
   - `dns_domain_entropy`
   - `dns_txt_null_ratio`

2. Train a LightGBM classifier to identify:
   - `BENIGN`
   - `VOLUMETRIC_DDOS`
   - `PORT_SCAN`
   - `BOTNET_C2_BEACON`

3. Implement an entropy/n-gram-based scorer for detecting `DGA_DNS_TUNNEL` activity.

4. Expose the following inference interface:

```python
predict_window(features: dict) -> ThreatAlert
```

The function must return:
- Predicted threat class.
- Confidence score (0.0–1.0).
- Top supporting evidence features.

5. Document the following in `docs/model_report.md`:
   - Feature engineering methodology.
   - Datasets and selected subsets.
   - Training and validation methodology.
   - Precision, recall, and F1-score.

**Independent testing:**

- Run `train_classifiers.py` on selected UNB CSV/PCAP subsets inside `data/`.
- Pass sample `WindowFeatureVector` dictionaries to `predict_window()`.
- Verify that the output follows the `ThreatAlert` schema.

### 4.3 Davis — Track 3: Orchestrator, Alerts & Dashboard

**Directories:** `src/alerts/`, `src/dashboard/`, `src/`

**Files to create:**

- `src/alerts/alert_schema.py`
- `src/features/schema.py`
- `src/main.py`
- `src/dashboard/app.py`

**Deliverables:**

1. Implement a standardized `ThreatAlert` JSON schema containing:
   - `timestamp`
   - `flow_id`
   - `threat_class`
   - `confidence_score`
   - `severity`
   - `evidence`
   - `latency_ms`

2. Integrate the complete processing pipeline inside `src/main.py`:

```text
Ingest → Feature Extraction → Model Inference → Alert Generation
```

3. Track bounded processing latency and sustained throughput (flows/sec).

4. Develop a Streamlit dashboard displaying:
   - Real-time security alerts.
   - Threat class distributions.
   - Severity-based filtering.
   - Throughput KPIs.
   - Processing latency.

---

## 5. Git Collaboration Rules

### 5.1 Shared Schema Contracts

The following files are locked contracts:

- `src/features/schema.py`
- `src/alerts/alert_schema.py`

Do not modify these files without discussing the changes with the entire team first. All three tracks depend on these exact field definitions.

### 5.2 Folder Ownership

Each team member should primarily work within their assigned directories.

| Member | Assigned directories |
|---|---|
| Abhinav | `src/ingest/` |
| Sathwik | `src/features/`, `src/models/`, `docs/` |
| Davis | `src/main.py`, `src/alerts/`, `src/dashboard/` |

Shared schemas are maintained collaboratively.

### 5.3 Sync Updates

Whenever a teammate merges changes into `dev`, synchronize your local branch:

```powershell
git pull origin dev
```

### 5.4 Commit and Push Changes

```powershell
git add .
git commit -m "feat(track): short description of changes"
git push -u origin feat/your-branch
```

After the first push, you can simply use:

```powershell
git push
```

Once your feature is ready, create a Pull Request on GitHub targeting `dev`.

Never push directly to `main` or `dev`.

---

## 6. Approved UNB Datasets and Targeted Subsets

| Threat class | UNB dataset | Targeted subset |
|---|---|---|
| `VOLUMETRIC_DDOS` | CIC-DDoS2019 | DrDoS_SYN, DrDoS_UDP, DrDoS_DNS |
| `PORT_SCAN` | CIC-IDS2017 | Friday-WorkingHours-Afternoon-PortScan |
| `BOTNET_C2_BEACON` | CIC-IDS2017 | Friday-WorkingHours-Morning (ARES Botnet) |
| `DGA_DNS_TUNNEL` | CIC-Bell-DNS2021 | Malware/DGA and DNS tunnelling records |
| `BENIGN` | CIC-IDS2017 | Monday-WorkingHours |

Dataset source: https://www.unb.ca/cic/datasets/

---

## 7. Standardized Alert Example

Example output from `alerts_stream.jsonl`:

```json
{
  "timestamp": "2026-12-05T05:14:22.418012+00:00",
  "flow_id": "172.16.4.88:59102->10.0.2.10:22/TCP",
  "src_ip": "172.16.4.88",
  "dst_ip": "10.0.2.10",
  "threat_class": "PORT_SCAN",
  "confidence_score": 0.91,
  "severity": "CRITICAL",
  "evidence": {
    "dst_port_fanout": 64,
    "incomplete_tcp_ratio": 0.94,
    "window_sec": 5
  },
  "latency_ms": 2.34
}
```

---

## 8. Project Responsibilities Summary

| Member | Primary responsibility |
|---|---|
| Abhinav | One-way traffic ingestion and throughput monitoring |
| Sathwik | Feature extraction, ML training, and inference |
| Davis | Pipeline orchestration, alert standardization, and dashboard |

**Project goal:** Build a working, modular, near-real-time network intrusion detection system that can process passive network traffic, identify selected cyber threats, and display actionable security alerts without requiring payload decryption or a return communication channel.

> **Technical clarification:** The local UDP socket implementation simulates one-way communication at the application level. It is not a physically enforced hardware data diode.
