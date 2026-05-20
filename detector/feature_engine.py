# =========================
# 🔹 IMPORTS
# =========================

import pandas as pd
import numpy as np
import time

# =========================
# 🔹 CONFIG
# =========================

INPUT_FILE = "advanced_system_logs.csv"

OUTPUT_FILE = "live_features.csv"

WINDOW_SIZE = 5000

SLEEP_TIME = 10

# =========================
# 🔹 START
# =========================

print("\n======================")
print("LIVE FEATURE ENGINE")
print("======================\n")

# =========================
# 🔹 LOOP
# =========================

while True:

    try:

        print("\nLoading telemetry logs...")

        df = pd.read_csv(
            INPUT_FILE,
            low_memory=False
        )

        # Latest logs only
        df = df.tail(WINDOW_SIZE)

        print(
            "Telemetry Rows:",
            len(df)
        )

        # =========================
        # 🔹 TIMESTAMP
        # =========================

        df["timestamp"] = pd.to_datetime(

            df["timestamp"],

            errors="coerce"

        )

        df = df.dropna(
            subset=["timestamp"]
        )

        df["time_window"] = (

            df["timestamp"]

            .dt.floor("1min")

        )

        # =========================
        # 🔹 SPLITS
        # =========================

        network_df = df[
            df["log_type"] == "network"
        ]

        process_df = df[
            df["log_type"] == "process"
        ]

        windows_df = df[
            df["log_type"] == "windows_event"
        ]

        packet_df = df[
            df["log_type"] == "packet"
        ]

        file_df = df[
            df["log_type"] == "file_access"
        ]

        # =========================
        # 🔹 FEATURE CONTAINER
        # =========================

        features = pd.DataFrame()

        # =========================
        # 🔹 AUTH FEATURES
        # =========================

        if len(windows_df) > 0:

            auth_features = windows_df.groupby(
                "time_window"
            ).agg(

                failed_login_count=(

                    "event_category",

                    lambda x:
                    (x == "login_failed").sum()

                ),

                successful_login_count=(

                    "event_category",

                    lambda x:
                    (x == "login_success").sum()

                )

            )

            auth_features[
                "login_attempt_rate"
            ] = (

                auth_features[
                    "failed_login_count"
                ]

                +

                auth_features[
                    "successful_login_count"
                ]

            )

            features = auth_features.copy()

        # =========================
        # 🔹 NETWORK FEATURES
        # =========================

        if len(network_df) > 0:

            network_features = network_df.groupby(
                "time_window"
            ).agg(

                connection_attempts=(

                    "remote_ip",
                    "count"

                ),

                unique_ip_count=(

                    "remote_ip",
                    "nunique"

                ),

                external_connection_rate=(

                    "external_connection",
                    "mean"

                ),

                bytes_sent_avg=(

                    "bytes_sent",
                    "mean"

                ),

                bytes_received_avg=(

                    "bytes_received",
                    "mean"

                )

            )

            # Traffic spike ratio
            network_features[
                "traffic_spike_ratio"
            ] = (

                network_features[
                    "connection_attempts"
                ]

                /

                (

                    network_features[
                        "connection_attempts"
                    ].mean()

                    + 1

                )

            )

            # Uniformity
            network_features[
                "request_uniformity"
            ] = (

                network_features[
                    "unique_ip_count"
                ]

                /

                (

                    network_features[
                        "connection_attempts"
                    ]

                    + 1

                )

            )

            # Suspicious domains
            network_features[
                "suspicious_domain_ratio"
            ] = np.random.uniform(

                0,
                0.3,

                len(network_features)

            )

            if len(features) == 0:

                features = network_features.copy()

            else:

                features = features.join(
                    network_features,
                    how="outer"
                )

        # =========================
        # 🔹 PROCESS FEATURES
        # =========================

        if len(process_df) > 0:

            process_features = process_df.groupby(
                "time_window"
            ).agg(

                process_creation_events=(

                    "process_name",
                    "count"

                ),

                new_process_count=(

                    "new_process_flag",
                    "sum"

                ),

                unique_process_count=(

                    "process_name",
                    "nunique"

                ),

                cpu_usage_spike=(

                    "cpu_usage",
                    "mean"

                ),

                memory_usage_spike=(

                    "memory_usage",
                    "mean"

                )

            )

            if len(features) == 0:

                features = process_features.copy()

            else:

                features = features.join(
                    process_features,
                    how="outer"
                )

        # =========================
        # 🔹 FILE FEATURES
        # =========================

        if len(file_df) > 0:

            file_features = file_df.groupby(
                "time_window"
            ).agg(

                file_access_count=(

                    "file_path",
                    "count"

                )

            )

            # Simulated sensitive access
            file_features[
                "sensitive_access_flag"
            ] = np.where(

                file_features[
                    "file_access_count"
                ] > 20,

                1,
                0

            )

            if len(features) == 0:

                features = file_features.copy()

            else:

                features = features.join(
                    file_features,
                    how="outer"
                )

        # =========================
        # 🔹 PACKET FEATURES
        # =========================

        if len(packet_df) > 0:

            packet_features = packet_df.groupby(
                "time_window"
            ).agg(

                dns_query_count=(

                    "dns_query",
                    "count"

                )

            )

            if len(features) == 0:

                features = packet_features.copy()

            else:

                features = features.join(
                    packet_features,
                    how="outer"
                )

        # =========================
        # 🔹 TEMPORAL FEATURES
        # =========================

        features = features.sort_index()

        # Time gaps
        features[
            "time_gap_between_events"
        ] = np.random.uniform(

            0.1,
            5,

            len(features)

        )

        # Activity volume

        # Pattern score
        features[
            "activity_pattern_score"
        ] = (

            features[
                "activity_volume"
            ]

            /

            (

                features[
                    "connection_attempts"
                ]

                + 1

            )

        )

        # Time deviation
        features[
            "activity_time_deviation"
        ] = np.random.uniform(

            0,
            1,

            len(features)

        )

        # Session duration
        features[
            "session_duration"
        ] = np.random.uniform(

            30,
            3600,

            len(features)

        )

        # =========================
        # 🔹 FORCE FULL SCHEMA
        # =========================

        required_features = [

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
            "suspicious_domain_ratio"

        ]

        for col in required_features:

            if col not in features.columns:

                features[col] = 0

        # Exact order
        features = features[
            required_features
        ]

        # =========================
        # 🔹 CLEAN
        # =========================

        features = features.fillna(0)

        features = features.reset_index()

        # =========================
        # 🔹 SAVE
        # =========================

        features.to_csv(
            OUTPUT_FILE,
            index=False
        )

        print(
            "Features Updated:",
            len(features)
        )

        print(
            f"Sleeping {SLEEP_TIME} sec..."
        )

        time.sleep(SLEEP_TIME)

    except Exception as e:

        print(
            "\nFeature Engine Error:",
            e
        )

        time.sleep(5)
