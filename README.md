# 🛡️ CipherTrace — Real-Time Cyber Attack Detection

An AI-powered cybersecurity pipeline that detects network anomalies and classifies attack types in real time using a hybrid **Isolation Forest + LSTM Autoencoder** approach, enriched with a **RAG system** backed by the MITRE ATT&CK knowledge base — with a live Streamlit dashboard and a local LLM (Mistral/TinyLlama via Ollama) for SOC-style threat reporting.

---

## 📁 Project Structure

```
CipherTrace/
├── data/
│   ├── advanced_system_logs.csv           # Raw telemetry collected by collector.py
│   ├── attack_chunks.json                 # Chunked MITRE ATT&CK techniques (from generateChunks.js)
│   ├── attack_index.faiss                 # FAISS vector index (JS/faiss-node)
│   ├── attack_metadata.json               # Metadata for FAISS index entries
│   ├── cyber_training_v3.csv              # Training dataset (all 8 attack types)
│   ├── enterprise-attack-17.1.json        # MITRE ATT&CK enterprise knowledge base
│   ├── live_features.csv                  # Real-time feature feed (24 features, written by feature_engine.py)
│   ├── semantic_attack_index.faiss        # FAISS semantic index (Python/faiss)
│   ├── semantic_documents.json            # Documents for semantic RAG retrieval
│   ├── semantic_metadata.json             # Metadata for semantic index entries
│   └── training_features.csv             # Normal traffic baseline for scaler fitting
│
├── detector/
│   ├── collector.py                       # Live system telemetry collector (network, process, DNS, file, Windows events)
│   ├── dashboard.py                       # Streamlit live dashboard
│   ├── detection_engine.py                # Main detection loop (Isolation Forest + LSTM + attack classifier)
│   ├── feature_engine.py                  # Aggregates raw telemetry into 24 ML features
│   ├── isolation_forest.pkl               # Trained Isolation Forest model
│   ├── latest_prediction.txt              # Latest attack classification (read by RAG server)
│   ├── lstm_threshold.txt                 # 99th percentile MSE threshold (auto-generated)
│   ├── lstm_weights.weights.h5            # LSTM Autoencoder weights
│   ├── predictions.csv                    # Full detection output per cycle
│   └── scaler.pkl                         # Fitted StandardScaler
│
├── python/
│   ├── build_faiss.py                     # Builds semantic FAISS index from attack_chunks.json
│   └── search_faiss.py                    # Queries semantic FAISS index (called by vectorSearch.js)
│
├── rag-system/                            # Node.js RAG + API backend
│   ├── api/
│   │   ├── generateResponse.js            # Builds prompt + calls Ollama (Mistral) for SOC report
│   │   ├── runDetectionSearch.js          # Reads latest_prediction.txt from detector
│   │   ├── runFullPipeline.js             # CLI pipeline: detect → retrieve → generate
│   │   ├── server.js                      # Express API server (POST /analyze → full RAG pipeline)
│   │   └── vectorSearch.js               # Calls search_faiss.py via child_process
│   ├── ingest/
│   │   ├── generateChunks.js              # Parses enterprise-attack JSON → attack_chunks.json
│   │   └── loadAttack.js                  # Loads and inspects MITRE ATT&CK data
│   ├── mapper/
│   │   ├── attackMap.js                   # Maps attack types to MITRE ATT&CK IDs + severity
│   │   └── mapAttack.ts                   # TypeScript version of attack mapper
│   ├── prompts/                           # Prompt templates
│   ├── vector-db/
│   │   ├── searchAttack.js                # Searches FAISS index via faiss-node + @xenova/transformers
│   │   └── storeEmbeddings.js             # Embeds attack chunks and stores into FAISS index
│   ├── package.json
│   └── package-lock.json
│
├── .gitignore
├── requirements.txt
└── README.md
```

---

## ⚙️ How It Works

```
collector.py  ──►  advanced_system_logs.csv
                            │
                            ▼
                   feature_engine.py
                   (aggregate → 24 features)
                            │
                            ▼
                    live_features.csv
                            │
                            ▼
              detection_engine.py
                            │
              ┌─────────────┴──────────────┐
              ▼                            ▼
    Isolation Forest              LSTM Autoencoder
    (outlier flag)               (MSE reconstruction error)
              │                            │
              └─────────── AND ────────────┘
                            │
                   classify_attack()
                  (rule-based classifier)
                            │
              ┌─────────────┴──────────────┐
              ▼                            ▼
       predictions.csv          latest_prediction.txt
                                           │
                                           ▼
                                  rag-system/api/server.js
                                  POST /analyze
                                           │
                              ┌────────────┴────────────┐
                              ▼                         ▼
                    vectorSearch.js            retrievedDocs
                  (calls search_faiss.py)    (MITRE ATT&CK)
                              │                         │
                              └────────────┬────────────┘
                                           ▼
                                  generateResponse.js
                                  Ollama (Mistral/TinyLlama)
                                           │
                                           ▼
                                  dashboard.py
                                  (Streamlit UI + AI SOC Report)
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
git clone https://github.com/Maestr006/CipherTrace.git
cd CipherTrace
```

### 2. Install Python dependencies
```bash
pip install -r requirements.txt
```

### 3. Install Node.js dependencies
```bash
cd rag-system
npm install
```

### 4. Install and start Ollama
Download from https://ollama.com and pull the model:
```bash
ollama pull mistral
# or for lower RAM usage:
ollama pull tinyllama
```

> All models, datasets, and pre-built FAISS indexes are already included in the repository. No retraining or index rebuilding needed.

---

## ▶️ Running the Pipeline

Open **five separate terminals**:

**Terminal 1 — Telemetry Collector:**
```bash
cd detector
python collector.py
```

**Terminal 2 — Feature Engine:**
```bash
cd detector
python feature_engine.py
```

**Terminal 3 — Detection Engine:**
```bash
cd detector
python detection_engine.py
```

**Terminal 4 — RAG API Server:**
```bash
cd rag-system/api
node server.js
```

**Terminal 5 — Live Dashboard:**
```bash
cd detector
streamlit run dashboard.py
```

Dashboard opens at: **http://localhost:8501**
RAG API runs at: **http://localhost:5000**

> Terminals 1 and 2 can be skipped if `live_features.csv` is already populated.

---

## 📊 Dashboard Features

- 🔴 **Alert banner** — severity-aware warning when an attack is detected
- 📈 **Anomaly timeline** — flagged rows over time coloured by attack type
- 📉 **MSE chart** — LSTM reconstruction error over time
- 🍩 **Attack distribution** — donut chart of attack type breakdown
- 📊 **Model agreement** — where Isolation Forest and LSTM agree/disagree
- 🗃️ **Detections table** — last 50 anomaly rows with key features
- 🤖 **AI SOC Report** — click "Generate AI Report" to query MITRE ATT&CK + get LLM threat analysis
- ⏱️ **Auto-refresh** — syncs every 10 seconds with the detection engine

---

## 🧠 Model Details

| Model | Purpose | Algorithm |
|---|---|---|
| Isolation Forest | Statistical outlier detection | Ensemble of isolation trees |
| LSTM Autoencoder | Temporal anomaly detection | Encoder-decoder sequence model |
| Hybrid (AND) | Final decision | Both models must agree to flag |
| FAISS + SentenceTransformer | Semantic retrieval | all-MiniLM-L6-v2 embeddings |
| Mistral / TinyLlama (Ollama) | SOC report generation | Local LLM via Ollama |

### LSTM Architecture
```
Input (seq_len=3, features=24)
  → LSTM(64) → LSTM(32)              Encoder
  → RepeatVector(3)                   Bottleneck
  → LSTM(32) → LSTM(64)              Decoder
  → TimeDistributed(Dense(24))       Output
```

### MITRE ATT&CK Coverage

| Attack Type | ATT&CK IDs |
|---|---|
| Brute Force | T1110, T1078 |
| DDoS | T1498 |
| Malware | T1204, T1059 |
| Data Exfiltration | T1041, T1020 |
| Phishing | T1566 |
| Insider Threat | T1530, T1651 |
| Reconnaissance | T1595, T1590 |
| Low and Slow | T1029, T1562 |

---

## 🔧 Configuration

**`detector/detection_engine.py`**

| Variable | Default | Description |
|---|---|---|
| `WINDOW_SIZE` | 1000 | Max rows read per detection cycle |
| `SLEEP_TIME` | 10 | Seconds between detection cycles |
| `SEQ_LEN` | 3 | LSTM input sequence length |
| `THRESHOLD_PATH` | `lstm_threshold.txt` | Pre-computed fixed MSE threshold |

**`detector/collector.py`**

| Variable | Default | Description |
|---|---|---|
| `COLLECTION_INTERVAL` | 5 | Seconds between telemetry collection cycles |
| `MONITOR_PATH` | `C:/Users` | Directory to monitor for file access events |
| `OUTPUT_FILE` | `advanced_system_logs.csv` | Raw telemetry output file |

**`rag-system/api/server.js`**

| Setting | Default | Description |
|---|---|---|
| `PORT` | 5000 | Express API server port |
| Ollama model | `tinyllama` | Swap to `mistral` for better quality reports |
| `num_predict` | 120 | Max tokens for LLM response |

---

## ⚠️ Important Notes

- The LSTM is trained on **normal traffic only** — attacks produce high reconstruction error since the model cannot reconstruct anomalous patterns.
- The anomaly threshold is computed at the **99th percentile** of normal training MSE and saved once — it never recalculates at runtime.
- **AND logic** requires both Isolation Forest and LSTM to flag a row before it is classified as an anomaly, reducing false positives.
- `scaler.pkl` and `lstm_weights.weights.h5` must come from the **same training run** — never mix files from different sessions.
- `collector.py` requires admin/root privileges for packet sniffing via `pyshark`. Windows users need **Npcap** installed.
- The RAG server calls `search_faiss.py` via Node.js `child_process` — ensure Python is on your system PATH.
- `node_modules/` is excluded from the repo — run `npm install` inside `rag-system/` after cloning.

---

## 🛠️ Tech Stack

| Layer | Technology |
|---|---|
| Telemetry Collection | Python, psutil, pyshark, watchdog, win32evtlog |
| Feature Engineering | Pandas, NumPy |
| Anomaly Detection | Scikit-learn (Isolation Forest), TensorFlow/Keras (LSTM) |
| Vector Search | FAISS, SentenceTransformers (all-MiniLM-L6-v2), faiss-node, @xenova/transformers |
| RAG Backend | Node.js, Express, Axios |
| LLM | Mistral / TinyLlama via Ollama (local, no API key needed) |
| Knowledge Base | MITRE ATT&CK Enterprise v17.1 |
| Dashboard | Streamlit, Plotly |
