# =========================
# IMPORTS
# =========================

import pandas as pd
import numpy as np
import time
import joblib
import os

from sklearn.preprocessing import StandardScaler
from keras.models import Model
from keras.layers import Input, LSTM, RepeatVector, TimeDistributed, Dense

# =========================
# CONFIGURATION
# =========================

INPUT_FILE      = "../data/live_features.csv"
TRAINING_FILE   = "../data/cyber_training_v2.csv"       # ← updated dataset (all 8 attack types)
OUTPUT_FILE     = "../detector/predictions.csv"
LATEST_FILE     = "../detector/latest_prediction.txt"
ISO_PATH        = "../detector/isolation_forest.pkl"
SCALER_PATH     = "../detector/scaler.pkl"
WEIGHTS_PATH    = "../detector/lstm_weights.weights.h5"  # ← weights only, no Keras version conflicts
THRESHOLD_PATH  = "../detector/lstm_threshold.txt"

WINDOW_SIZE = 1000
SLEEP_TIME  = 10
SEQ_LEN     = 3

# =========================
# REQUIRED FEATURES (24)
# =========================

REQUIRED_FEATURES = [
    "failed_login_count",
    "successful_login_count",
    "process_creation_events",
    "login_attempt_rate",
    "connection_attempts",
    "unique_ip_count",
    "external_connection_rate",
    "bytes_sent_avg",
    "bytes_received_avg",
    "traffic_spike_ratio",
    "request_uniformity",
    "new_process_count",
    "cpu_usage_spike",
    "memory_usage_spike",
    "unique_process_count",
    "file_access_count",
    "sensitive_access_flag",
    "dns_query_count",
    "time_gap_between_events",
    "activity_volume",
    "activity_pattern_score",
    "activity_time_deviation",
    "session_duration",
    "suspicious_domain_ratio",
]

# =========================
# BUILD LSTM AUTOENCODER
# Architecture defined locally — weights loaded separately
# This bypasses ALL Keras version conflicts permanently
# =========================

def build_lstm_autoencoder(seq_len, n_features):
    inputs  = Input(shape=(seq_len, n_features))
    enc1    = LSTM(64, activation="tanh", return_sequences=True)(inputs)
    enc2    = LSTM(32, activation="tanh", return_sequences=False)(enc1)
    rep     = RepeatVector(seq_len)(enc2)
    dec1    = LSTM(32, activation="tanh", return_sequences=True)(rep)
    dec2    = LSTM(64, activation="tanh", return_sequences=True)(dec1)
    outputs = TimeDistributed(Dense(n_features))(dec2)
    model   = Model(inputs, outputs)
    model.compile(optimizer="adam", loss="mse")
    return model

# =========================
# HELPER: PREPARE FEATURES
# =========================

def prepare_features(df):
    drop_cols = ["time_window", "timestamp", "label", "attack_type"]
    X = df.drop(columns=drop_cols, errors="ignore")
    X = X.select_dtypes(include=[np.number]).fillna(0)

    for col in REQUIRED_FEATURES:
        if col not in X.columns:
            X[col] = 0

    X = X[REQUIRED_FEATURES]
    X.replace([np.inf, -np.inf], 0, inplace=True)
    return X

# =========================
# HELPER: FIT & SAVE SCALER
# =========================

def fit_and_save_scaler(training_path, scaler_path):
    print("Fitting new StandardScaler on training data...")
    df_train = pd.read_csv(training_path)
    X_train  = prepare_features(df_train)
    scaler   = StandardScaler()
    scaler.fit(X_train)
    joblib.dump(scaler, scaler_path)
    print(f"Scaler saved → {scaler_path}")
    return scaler

# =========================
# HELPER: LOAD SCALER
# =========================

def load_scaler(scaler_path, training_path):
    if os.path.exists(scaler_path):
        obj = joblib.load(scaler_path)
        if hasattr(obj, "mean_") and hasattr(obj, "transform"):
            print("Scaler loaded ✓")
            return obj
        else:
            print("⚠️  scaler.pkl is not a fitted StandardScaler — refitting...")
    else:
        print("⚠️  scaler.pkl not found — fitting from training data...")

    if not os.path.exists(training_path):
        raise FileNotFoundError(
            f"Training file '{training_path}' not found. "
            "Run retrain.py first to generate all model files."
        )
    return fit_and_save_scaler(training_path, scaler_path)

# =========================
# HELPER: COMPUTE & SAVE LSTM THRESHOLD
# =========================

def compute_lstm_threshold(lstm_model, scaler, training_path, threshold_path, seq_len=3, percentile=99):
    print("Computing LSTM threshold from training data...")
    df_train = pd.read_csv(training_path)

    if "attack_type" in df_train.columns:
        df_normal = df_train[df_train["attack_type"].str.lower() == "normal"]
    elif "label" in df_train.columns:
        df_normal = df_train[df_train["label"] == 0]
    else:
        df_normal = df_train

    X_normal = prepare_features(df_normal)
    X_scaled = scaler.transform(X_normal)
    seqs     = create_sequences(X_scaled, seq_len)

    if len(seqs) == 0:
        raise ValueError("Not enough normal training rows to form sequences.")

    recon     = lstm_model.predict(seqs, verbose=0)
    mse       = np.mean(np.power(seqs - recon, 2), axis=(1, 2))
    threshold = float(np.percentile(mse, percentile))

    with open(threshold_path, "w") as f:
        f.write(str(threshold))

    print(f"LSTM threshold ({percentile}th pct MSE): {threshold:.6f}")
    print(f"Threshold saved → {threshold_path}")
    return threshold

# =========================
# HELPER: LOAD LSTM THRESHOLD
# =========================

def load_lstm_threshold(threshold_path, lstm_model, scaler, training_path, seq_len=3):
    if os.path.exists(threshold_path):
        with open(threshold_path) as f:
            threshold = float(f.read().strip())
        print(f"LSTM threshold loaded: {threshold:.6f} ✓")
        return threshold
    else:
        print("⚠️  No saved threshold — computing from training data...")
        return compute_lstm_threshold(lstm_model, scaler, training_path, threshold_path, seq_len)

# =========================
# HELPER: CREATE SEQUENCES
# =========================

def create_sequences(data, seq_len=3):
    return np.array([data[i:i + seq_len] for i in range(len(data) - seq_len)])

# =========================
# ATTACK CLASSIFIER
# =========================

def classify_attack(row):

    # Brute Force
    if (
        row["failed_login_count"] > 15
        and row["login_attempt_rate"] > 0.5
    ):
        return "Brute Force"

    # DDoS
    if (
        row["connection_attempts"] > 500
        and row["traffic_spike_ratio"] > 3
        and row["unique_ip_count"] > 50
    ):
        return "DDoS"

    # Malware
    if (
        row["new_process_count"] > 25
        or row["unique_process_count"] > 40
    ):
        if (
            row["cpu_usage_spike"] > 0.70
            or row["memory_usage_spike"] > 0.70
        ):
            return "Malware"

    # Data Exfiltration
    if (
        row["external_connection_rate"] > 0.8
        and row["bytes_sent_avg"] > row["bytes_received_avg"] * 2
    ):
        return "Data Exfiltration"

    # Phishing
    if (
        row["suspicious_domain_ratio"] > 0.4
        and row["dns_query_count"] > 20
    ):
        return "Phishing"

    # Insider Threat
    if (
        row["sensitive_access_flag"] == 1
        and row["file_access_count"] > 50
    ):
        return "Insider Threat"

    # Reconnaissance
    if (
        row["unique_ip_count"] > 30
        and row["connection_attempts"] > 100
        and row["request_uniformity"] > 0.8
    ):
        return "Reconnaissance"

    # Low and Slow
    if (
        row["activity_pattern_score"] > 0.85
        and row["activity_time_deviation"] > 0.7
    ):
        return "Low and Slow Attack"

    return "Unknown Anomaly"

# =========================
# LOAD MODELS
# =========================

print("\n========================")
print("LIVE DETECTION ENGINE")
print("========================\n")

print("Loading scaler...")
scaler = load_scaler(SCALER_PATH, TRAINING_FILE)

print("Loading Isolation Forest...")
iso_model = joblib.load(ISO_PATH)
print("Isolation Forest loaded ✓")

print("Loading LSTM model...")
lstm_model = build_lstm_autoencoder(SEQ_LEN, len(REQUIRED_FEATURES))
lstm_model.load_weights(WEIGHTS_PATH)
print("LSTM model loaded ✓")

print("Loading LSTM threshold...")
LSTM_THRESHOLD = load_lstm_threshold(
    THRESHOLD_PATH, lstm_model, scaler, TRAINING_FILE, SEQ_LEN
)

print("\nAll models loaded. Starting detection loop...\n")

# =========================
# CONTINUOUS DETECTION LOOP
# =========================

while True:
    try:
        print("\nLoading live features...")

        if not os.path.exists(INPUT_FILE):
            print(f"⚠️  {INPUT_FILE} not found — waiting for collector.py to generate it...")
            time.sleep(SLEEP_TIME)
            continue

        df = pd.read_csv(INPUT_FILE).tail(WINDOW_SIZE)

        if len(df) < SEQ_LEN + 1:
            print(f"⚠️  Not enough rows ({len(df)}) to form sequences — waiting...")
            time.sleep(SLEEP_TIME)
            continue

        print(f"Feature rows loaded: {len(df)}")

        # Prepare & scale
        X        = prepare_features(df)
        X_scaled = scaler.transform(X)

        # Isolation Forest
        iso_preds = iso_model.predict(X_scaled)
        iso_preds = np.where(iso_preds == -1, 1, 0)
        print(f"  ISO flagged:  {np.sum(iso_preds == 1)} / {len(iso_preds)}")

        # LSTM sequences
        test_seq = create_sequences(X_scaled, SEQ_LEN)

        if len(test_seq) == 0:
            print("⚠️  Not enough rows to form LSTM sequences — waiting...")
            time.sleep(SLEEP_TIME)
            continue

        print("Generating LSTM predictions...")

        # LSTM reconstruction error
        recon      = lstm_model.predict(test_seq, verbose=0)
        mse        = np.mean(np.power(test_seq - recon, 2), axis=(1, 2))
        lstm_preds = (mse > LSTM_THRESHOLD).astype(int)
        print(f"  LSTM flagged: {np.sum(lstm_preds == 1)} / {len(lstm_preds)}")

        # Align lengths (LSTM output is SEQ_LEN shorter than input)
        min_len      = min(len(lstm_preds), len(iso_preds) - SEQ_LEN)
        iso_trimmed  = iso_preds[SEQ_LEN : SEQ_LEN + min_len]
        lstm_trimmed = lstm_preds[:min_len]
        mse_trimmed  = mse[:min_len]

        # Hybrid AND decision — both models must flag to raise alert
        final_preds = np.where(
            (iso_trimmed == 1) & (lstm_trimmed == 1), 1, 0
        )

        # Build results dataframe
        results_df = df.iloc[SEQ_LEN : SEQ_LEN + min_len].copy()
        results_df["isolation_forest"] = iso_trimmed
        results_df["lstm_anomaly"]     = lstm_trimmed
        results_df["final_prediction"] = final_preds
        results_df["anomaly_score"]    = mse_trimmed
        results_df["attack_type"]      = "Normal"

        # Classify anomalies
        anomaly_mask = results_df["final_prediction"] == 1
        if anomaly_mask.any():
            results_df.loc[anomaly_mask, "attack_type"] = (
                results_df[anomaly_mask].apply(classify_attack, axis=1)
            )

        # Save predictions CSV
        results_df.to_csv(OUTPUT_FILE, index=False)

        # Save latest attack type for RAG system
        latest_attack = "Normal"
        anomalies = results_df[results_df["final_prediction"] == 1]
        if len(anomalies) > 0:
            latest_attack = anomalies["attack_type"].iloc[-1]

        with open(LATEST_FILE, "w") as f:
            f.write(latest_attack)

        # Summary
        print("\n========================")
        print("DETECTION CYCLE COMPLETE")
        print("========================")
        print(f"  Rows analysed:    {len(results_df)}")
        print(f"  Anomalies found:  {int(np.sum(final_preds))}")
        print(f"  LSTM threshold:   {LSTM_THRESHOLD:.6f}")
        print(f"  Latest attack:    {latest_attack}")
        print(f"\nSleeping {SLEEP_TIME}s...")

        time.sleep(SLEEP_TIME)

    except KeyboardInterrupt:
        print("\nDetection engine stopped by user.")
        break

    except Exception as e:
        print(f"\n⚠️  Detection engine error: {e}")
        import traceback
        traceback.print_exc()
        time.sleep(5)