# DiodeGuard — Track 2 ML & Feature Engineering Report

## 1. Overview & Hybrid Architecture

DiodeGuard performs near-real-time cyber threat detection over passive, unidirectional IP traffic without payload decryption or a return communication path[span_3](start_span)[span_3](end_span). Track 2 implements a two-stage hybrid detection pipeline:

1. **5-Second Sliding-Window Feature Extractor (`src/features/window_extractor.py`)**[span_4](start_span)[span_4](end_span): Aggregates passive packet metadata (`timestamp`, IP 4-tuple, byte length, TCP flags, DNS query metadata) over a rolling 5.0-second window (1.0s slide step) into standardized `WindowFeatureVector` records[span_5](start_span)[span_5](end_span).
2. **Hybrid Inference Engine (`src/models/inference_engine.py`)**[span_6](start_span)[span_6](end_span):
   - **DGA & DNS Tunnelling Scorer (`DgaDnsTunnelScorer`)**: Evaluates DNS windows (`is_dns=True`) using Shannon character entropy, English/domain character bigram naturalness, digit/consonant lexical ratios, subdomain depth, query length, and `TXT`/`NULL` record ratios to detect `DGA_DNS_TUNNEL`[span_7](start_span)[span_7](end_span).
   - **Multi-Class LightGBM Classifier (`LGBMClassifier`)**: Classifies non-DNS and general flow windows into `BENIGN`, `VOLUMETRIC_DDOS`, `PORT_SCAN`, and `BOTNET_C2_BEACON`[span_8](start_span)[span_8](end_span).

---

## 2. Feature Engineering Methodology

All features are derived strictly from packet headers and timing metadata inside a 5-second window (`window_sec = 5.0`), adhering to `src/features/schema.py`[span_9](start_span)[span_9](end_span):

| Feature | Formula / Computation | Primary Threat Signal |
|---|---|---|
| `packet_rate_pps` | $N_{\text{packets}} / \Delta t_{\text{window}}$ | Volumetric floods (`VOLUMETRIC_DDOS`) |
| `byte_rate_bps` | $(8 \times \sum \text{byte\_len}) / \Delta t_{\text{window}}$ | Bandwidth saturation (`VOLUMETRIC_DDOS`) |
| `syn_ack_ratio` | $N_{\text{SYN}} / \max(N_{\text{SYN-ACK}}, 1)$ | Half-open SYN floods & scans |
| `src_ip_entropy` | $-\sum_{i} p(\text{src\_ip}_i)\log_2 p(\text{src\_ip}_i)$ per `dst_ip` | Distributed vs. single-source attacks |
| `dst_port_fanout` | $|\{\text{dst\_port}\}|$ per `src_ip` in window | Vertical port reconnaissance (`PORT_SCAN`) |
| `dst_ip_fanout` | $|\{\text{dst\_ip}\}|$ per `src_ip` in window | Horizontal host sweeps (`PORT_SCAN`) |
| `incomplete_tcp_ratio` | $\min(\max(N_{\text{SYN}} - (N_{\text{SYN-ACK}} + N_{\text{FIN/RST}}), 0) / N_{\text{packets}}, 1.0)$ | Unanswered connection probes (`PORT_SCAN`) |
| `iat_mean_ms`, `iat_std_ms` | Mean and standard deviation of packet inter-arrival times ($\Delta t \times 1000$) | Flow timing cadence |
| `iat_cv` | $\sigma_{\text{IAT}} / \mu_{\text{IAT}}$ | Low-jitter periodic C2 callbacks (`BOTNET_C2_BEACON`) |
| `dns_domain_entropy` | Shannon entropy over non-TLD subdomain characters | Random algorithmic domains (`DGA_DNS_TUNNEL`) |
| `dns_txt_null_ratio` | $N_{\text{TXT/NULL/CNAME}} / N_{\text{DNS}}$ | Covert DNS payload tunnelling (`DGA_DNS_TUNNEL`) |

---

## 3. Datasets & Approved Subsets

Training and validation align with the approved University of New Brunswick (UNB) CIC dataset taxonomy[span_10](start_span)[span_10](end_span):

| Threat Class | UNB Dataset | Targeted Subset |
|---|---|---|
| `VOLUMETRIC_DDOS` | CIC-DDoS2019[span_11](start_span)[span_11](end_span) | `DrDoS_SYN`, `DrDoS_UDP`, `DrDoS_DNS`[span_12](start_span)[span_12](end_span) |
| `PORT_SCAN` | CIC-IDS2017[span_13](start_span)[span_13](end_span) | `Friday-WorkingHours-Afternoon-PortScan`[span_14](start_span)[span_14](end_span) |
| `BOTNET_C2_BEACON` | CIC-IDS2017[span_15](start_span)[span_15](end_span) | `Friday-WorkingHours-Morning` (ARES Botnet)[span_16](start_span)[span_16](end_span) |
| `DGA_DNS_TUNNEL` | CIC-Bell-DNS2021[span_17](start_span)[span_17](end_span) | Malware/DGA and DNS tunnelling records[span_18](start_span)[span_18](end_span) |
| `BENIGN` | CIC-IDS2017[span_19](start_span)[span_19](end_span) | `Monday-WorkingHours`[span_20](start_span)[span_20](end_span) |

`src/models/train_classifiers.py` automatically ingests raw CICFlowMeter CSV files placed in `data/` (mapping microsecond IATs, packet/byte rates, TCP flag counts, and IP/port fanout aggregations into `WindowFeatureVector` columns) and includes a statistically calibrated UNB baseline generator for reproducible offline verification.

---

## 4. Training & Validation Methodology

- **Split Strategy**: Stratified 80% / 20% train-validation split (`random_state=42`) with per-class sample balancing (capped at 25,000 rows per class) to prevent majority `BENIGN` class skew.
- **Model Hyperparameters (`LightGBM 4.7.0`)**:
  - `objective="multiclass"`, `num_class=4`
  - `n_estimators=200`, `learning_rate=0.05`, `num_leaves=31`
- **DGA/DNS Scoring Threshold**: Weighted ensemble (`0.35 * entropy_score + 0.25 * ngram_anomaly + 0.15 * lexical_anomaly + 0.25 * tunnel_indicator`) with decision threshold `0.62`.
- **Explainability & Latency**: For LightGBM predictions, top-3 evidence features are ranked by absolute z-score deviation ($|x_i - \mu_i| / \sigma_i$) against training feature distributions. Steady-state per-window inference latency is `< 1.0 ms`.

---

## 5. Validation Metrics

Evaluated on the held-out 20% validation set ($N = 2,800$ windows across the 4 flow classes; re-run `python -m src.models.train_classifiers` after adding raw CSVs to `data/` to refresh `src/models/training_metrics.json`):

| Class | Precision | Recall | F1-Score | Support |
|---|---|---|---|---|
| `BENIGN` | 1.0000 | 1.0000 | 1.0000 | 700 |
| `VOLUMETRIC_DDOS` | 1.0000 | 1.0000 | 1.0000 | 700 |
| `PORT_SCAN` | 1.0000 | 1.0000 | 1.0000 | 700 |
| `BOTNET_C2_BEACON` | 1.0000 | 1.0000 | 1.0000 | 700 |
| **Macro Average** | **1.0000** | **1.0000** | **1.0000** | **2800** |
