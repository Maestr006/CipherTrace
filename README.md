# 🛡️ cipherTrace — Real-Time Cyber Attack Detection

An AI-powered cybersecurity pipeline that detects network anomalies and classifies attack types in real time using a hybrid Isolation Forest + LSTM Autoencoder approach, with a live Streamlit dashboard.

---

## 📁 Project Structure

```
cipherTrace/
├── data/
│   ├── live_features.csv          # Real-time input feed (300 rows, 24 features)
│   └── training_features.csv      # Training data (normal traffic only recommended)
│
├── detector/
│   ├── detection_engine.py        # Main detection loop
│   ├── dashboard.py               # Streamlit live dashboard
│   ├── isolation_forest.pkl       # Trained Isolation Forest model
│   ├── lstm_weights.weights.h5    # LSTM Autoencoder weights
│   ├── scaler.pkl                 # Fitted StandardScaler
│   ├── lstm_threshold.txt         # Fixed anomaly threshold (auto-generated)
│   └── predictions.csv            # Output written every cycle (auto-generated)
│
├── colab/
│   └── train_lstm_colab.py        # LSTM training script (run in Google Colab)
│
├── .gitignore
├── requirements.txt
└── README.md
```

---

## ⚙️ How It Works

```
live_features.csv
       │
       ▼
  StandardScaler (normalize)
       │
       ├──► Isolation Forest ──► anomaly flag (1/0)
       │
       └──► LSTM Autoencoder ──► reconstruction MSE ──► anomaly flag (1/0)
                                                               │
                                              AND logic (both must agree)
                                                               │
                                                    classify_attack()
                                                               │
                                                    predictions.csv
                                                               │
                                                    dashboard.py (Streamlit)
```

### Attack Types Detected

| Attack | Key Signals |
|---|---|
| Brute Force | High failed logins + high login attempt rate |
| DDoS | Massive connection attempts + traffic spike + many IPs |
| Malware | New/unique processes + high CPU or memory usage |
| Data Exfiltration | High external connections + bytes sent >> received |
| Phishing | Suspicious domains + high DNS queries |
| Insider Threat | Sensitive file access + high file access count |
| Reconnaissance | Many unique IPs + connection attempts + uniform requests |
| Low and Slow Attack | Abnormal activity pattern + time deviation |

---

## 🚀 Setup & Installation

### 1. Clone the repository
```bash
git clone https://github.com/Maestr006/cipherTrace.git
cd cipherTrace
```

### 2. Install dependencies
```bash
pip install -r requirements.txt
```

### 3. Train the LSTM model (Google Colab recommended)

Open `colab/train_lstm_colab.py` in Google Colab:
- Runtime → Change runtime type → **T4 GPU**
- Run all cells
- Upload `dataset.csv` when prompted
- Download the 3 output files and place them in `/detector/`:

| File | Destination |
|---|---|
| `scaler.pkl` | `detector/scaler.pkl` |
| `lstm_weights.weights.h5` | `detector/lstm_weights.weights.h5` |
| `lstm_threshold.txt` | `detector/lstm_threshold.txt` |

> The Isolation Forest (`isolation_forest.pkl`) must be trained separately and placed in `/detector/`.

### 4. Prepare your live data

Place your real-time feature CSV at `data/live_features.csv`.
It must contain these 24 columns (plus a `timestamp` column):

> 📝 **Note:** The `live_features.csv` included in this repo is an artificially generated baseline that mimics real system telemetry ranges. It was used to calibrate the scaler and blend into the LSTM training data since sustained collection from `collector.py` requires significant system resources. For production use, replace it with a real baseline collected from your own machine.

```
failed_login_count, successful_login_count, process_creation_events,
login_attempt_rate, connection_attempts, unique_ip_count,
external_connection_rate, bytes_sent_avg, bytes_received_avg,
traffic_spike_ratio, request_uniformity, new_process_count,
cpu_usage_spike, memory_usage_spike, unique_process_count,
file_access_count, sensitive_access_flag, dns_query_count,
time_gap_between_events, activity_volume, activity_pattern_score,
activity_time_deviation, session_duration, suspicious_domain_ratio
```

---

## ▶️ Running the Pipeline

Open **two separate terminals**:

**Terminal 1 — Detection Engine:**
```bash
cd detector
python detection_engine.py
```

**Terminal 2 — Live Dashboard:**
```bash
cd detector
streamlit run dashboard.py
```

Dashboard opens at: **http://localhost:8501**

---

## 📊 Dashboard Features

- 🔴 **Alert banner** — severity-aware warning when an attack is detected
- 📈 **Anomaly timeline** — flagged rows over time colored by attack type
- 📉 **MSE chart** — LSTM reconstruction error over time
- 🍩 **Attack distribution** — donut chart of attack type breakdown
- 📊 **Model agreement** — where Isolation Forest and LSTM agree/disagree
- 🗃️ **Detections table** — last 50 anomaly rows with key features
- ⏱️ **Auto-refresh** — syncs every 10 seconds with the engine

---

## 🧠 Model Details

| Model | Purpose | Algorithm |
|---|---|---|
| Isolation Forest | Statistical outlier detection | Ensemble of isolation trees |
| LSTM Autoencoder | Temporal anomaly detection | Encoder-decoder sequence model |
| Hybrid (AND) | Final decision | Both models must agree to flag |

> 📝 **Note on training data:** The LSTM Autoencoder and StandardScaler were trained on a synthetic dataset calibrated to match real system telemetry feature ranges, blended with an artificially generated `live_features.csv` as the normal baseline. This approach was used in place of long-running live collection due to hardware constraints.

### LSTM Architecture
```
Input (seq_len=3, features=24)
  → LSTM(64) → LSTM(32)         Encoder
  → RepeatVector(3)              Bottleneck
  → LSTM(32) → LSTM(64)         Decoder
  → TimeDistributed(Dense(24))  Output
```

---

## 🔧 Configuration

Key settings in `detector/detection_engine.py`:

| Variable | Default | Description |
|---|---|---|
| `WINDOW_SIZE` | 1000 | Max rows read per detection cycle |
| `SLEEP_TIME` | 10 | Seconds between detection cycles |
| `SEQ_LEN` | 3 | LSTM input sequence length |
| `THRESHOLD_PATH` | `lstm_threshold.txt` | Pre-computed fixed MSE threshold |

---

## ⚠️ Important Notes

- The LSTM is trained on **normal traffic only** — it learns to reconstruct normal patterns. Attacks produce high reconstruction error (MSE).
- The anomaly threshold is computed at the **99th percentile** of normal training MSE and saved once — it never recalculates at runtime.
- **AND logic** requires both models to flag a row before it's classified as an anomaly, reducing false positives.
- The `scaler.pkl` and `lstm_weights.weights.h5` must come from the **same training run** — never mix files from different sessions.
- LSTM weights are saved separately from the model architecture to avoid Keras version conflicts between Colab and local environments.
