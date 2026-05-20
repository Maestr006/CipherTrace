import pandas as pd
import psutil
import platform
import socket
import time
import os
import threading
import ipaddress
import pyshark

from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# =========================
# 🔹 WINDOWS EVENT SUPPORT
# =========================

WINDOWS_AVAILABLE = False

try:
    import win32evtlog
    WINDOWS_AVAILABLE = True
except:
    pass

# =========================
# 🔹 CONFIGURATION
# =========================

OUTPUT_FILE = "advanced_system_logs.csv"

COLLECTION_INTERVAL = 5

MAX_NETWORK_CONNECTIONS = 100
MAX_PROCESSES = 100
MAX_WINDOWS_EVENTS = 100

# ⚠️ CHANGE THIS TO YOUR TARGET FOLDER
MONITOR_PATH = "C:/Users"

SYSTEM = platform.system()

# =========================
# 🔹 GLOBAL TRACKERS
# =========================

known_processes = set()

packet_logs = []

file_access_logs = []

active_sessions = {}

# =========================
# 🔹 SYSTEM METRICS
# =========================

def get_system_metrics():

    return {

        "system_timestamp": str(datetime.now()),

        "cpu_usage": psutil.cpu_percent(interval=1),

        "memory_usage": psutil.virtual_memory().percent,

        "disk_usage": psutil.disk_usage('/').percent

    }

# =========================
# 🔹 NETWORK IO
# =========================

def get_network_io():

    try:

        io = psutil.net_io_counters()

        return {

            "bytes_sent": io.bytes_sent,

            "bytes_received": io.bytes_recv,

            "packets_sent": io.packets_sent,

            "packets_received": io.packets_recv

        }

    except:

        return {}

# =========================
# 🔹 EXTERNAL IP CHECK
# =========================

def is_external_ip(ip):

    try:

        return not ipaddress.ip_address(ip).is_private

    except:

        return False

# =========================
# 🔹 NETWORK CONNECTIONS
# =========================

def get_network_logs():

    logs = []

    try:

        connections = psutil.net_connections()

        for conn in connections[:MAX_NETWORK_CONNECTIONS]:

            local_ip = None
            local_port = None

            remote_ip = None
            remote_port = None

            protocol = "UNKNOWN"

            external_connection = 0

            try:

                if conn.laddr:
                    local_ip = conn.laddr.ip
                    local_port = conn.laddr.port

            except:
                pass

            try:

                if conn.raddr:

                    remote_ip = conn.raddr.ip
                    remote_port = conn.raddr.port

                    external_connection = int(
                        is_external_ip(remote_ip)
                    )

            except:
                pass

            try:

                if conn.type == socket.SOCK_STREAM:
                    protocol = "TCP"

                elif conn.type == socket.SOCK_DGRAM:
                    protocol = "UDP"

            except:
                pass

            logs.append({

                "timestamp": str(datetime.now()),

                "log_type": "network",

                "local_ip": local_ip,

                "local_port": local_port,

                "remote_ip": remote_ip,

                "remote_port": remote_port,

                "protocol": protocol,

                "external_connection": external_connection,

                "connection_status": conn.status,

                "pid": conn.pid

            })

    except Exception as e:

        print("Network collection error:", e)

    return logs

# =========================
# 🔹 PROCESS TELEMETRY
# =========================

def get_process_logs():

    logs = []

    global known_processes

    current_processes = set()

    try:

        for proc in psutil.process_iter([

            'pid',
            'name',
            'username',
            'cpu_percent',
            'memory_percent'

        ]):

            try:

                info = proc.info

                pid = info.get("pid")

                current_processes.add(pid)

                new_process_flag = 0

                if pid not in known_processes:
                    new_process_flag = 1

                process_create_time = None

                try:
                    process_create_time = str(
                        datetime.fromtimestamp(
                            proc.create_time()
                        )
                    )
                except:
                    pass

                exe_path = None

                try:
                    exe_path = proc.exe()
                except:
                    pass

                parent_pid = None

                try:
                    parent_pid = proc.ppid()
                except:
                    pass

                logs.append({

                    "timestamp": str(datetime.now()),

                    "log_type": "process",

                    "process_name": info.get("name"),

                    "username": info.get("username"),

                    "process_cpu": info.get("cpu_percent"),

                    "process_memory": info.get("memory_percent"),

                    "pid": pid,

                    "parent_pid": parent_pid,

                    "new_process_flag": new_process_flag,

                    "process_create_time": process_create_time,

                    "exe_path": exe_path

                })

            except:
                pass

            if len(logs) >= MAX_PROCESSES:
                break

        known_processes = current_processes

    except Exception as e:

        print("Process collection error:", e)

    return logs

# =========================
# 🔹 WINDOWS SECURITY EVENTS
# =========================

def get_windows_event_logs():

    logs = []

    if not WINDOWS_AVAILABLE:
        return logs

    try:

        server = 'localhost'

        log_type = 'Security'

        hand = win32evtlog.OpenEventLog(
            server,
            log_type
        )

        flags = (
            win32evtlog.EVENTLOG_BACKWARDS_READ |
            win32evtlog.EVENTLOG_SEQUENTIAL_READ
        )

        total = 0

        while total < MAX_WINDOWS_EVENTS:

            events = win32evtlog.ReadEventLog(
                hand,
                flags,
                0
            )

            if not events:
                break

            for event in events:

                try:

                    event_id = event.EventID & 0xFFFF

                    event_category = "other"

                    if event_id == 4624:
                        event_category = "login_success"

                    elif event_id == 4625:
                        event_category = "login_failed"

                    elif event_id == 4634:
                        event_category = "logout"

                    elif event_id == 4688:
                        event_category = "process_creation"

                    elif event_id == 4663:
                        event_category = "file_access"

                    logs.append({

                        "timestamp": str(event.TimeGenerated),

                        "log_type": "windows_event",

                        "event_id": event_id,

                        "event_category": event_category,

                        "event_source": event.SourceName,

                        "event_type": event.EventType,

                        "computer": event.ComputerName

                    })

                    total += 1

                    if total >= MAX_WINDOWS_EVENTS:
                        break

                except:
                    pass

    except Exception as e:

        print("Windows event error:", e)

    return logs

# =========================
# 🔹 DNS + PACKET MONITORING
# =========================

def packet_sniffer():

    global packet_logs

    try:

        capture = pyshark.LiveCapture(
            interface=None,
            display_filter="dns or tcp or udp"
        )

        for packet in capture.sniff_continuously():

            try:

                log = {

                    "timestamp": str(datetime.now()),

                    "log_type": "packet"

                }

                # IP Info
                try:
                    log["src_ip"] = packet.ip.src
                    log["dst_ip"] = packet.ip.dst
                except:
                    pass

                # DNS Queries
                try:
                    log["dns_query"] = packet.dns.qry_name
                except:
                    pass

                # TCP
                try:
                    log["src_port"] = packet.tcp.srcport
                    log["dst_port"] = packet.tcp.dstport
                except:
                    pass

                packet_logs.append(log)

                # Limit memory
                if len(packet_logs) > 500:
                    packet_logs = packet_logs[-500:]

            except:
                pass

    except Exception as e:

        print("Packet sniffer error:", e)

# =========================
# 🔹 FILE ACCESS MONITORING
# =========================

class FileMonitorHandler(FileSystemEventHandler):

    def on_any_event(self, event):

        global file_access_logs

        file_access_logs.append({

            "timestamp": str(datetime.now()),

            "log_type": "file_access",

            "file_event_type": event.event_type,

            "file_path": event.src_path,

            "is_directory": event.is_directory

        })

        # Limit memory
        if len(file_access_logs) > 500:

            file_access_logs = file_access_logs[-500:]

# =========================
# 🔹 START FILE MONITORING
# =========================

def start_file_monitor():

    event_handler = FileMonitorHandler()

    observer = Observer()

    observer.schedule(

        event_handler,

        MONITOR_PATH,

        recursive=True

    )

    observer.start()

    print(f"\nMonitoring files at: {MONITOR_PATH}")

# =========================
# 🔹 COMBINE ALL LOGS
# =========================

def collect_all_logs():

    all_logs = []

    metrics = get_system_metrics()

    network_io = get_network_io()

    network_logs = get_network_logs()

    process_logs = get_process_logs()

    windows_logs = []

    if SYSTEM == "Windows":
        windows_logs = get_windows_event_logs()

    for source in [

        network_logs,
        process_logs,
        windows_logs,
        packet_logs,
        file_access_logs

    ]:

        for log in source:

            log.update(metrics)

            log.update(network_io)

            all_logs.append(log)

    return pd.DataFrame(all_logs)

# =========================
# 🔹 SAVE LOGS
# =========================

def save_logs(df):

    try:

        if os.path.exists(OUTPUT_FILE):

            existing = pd.read_csv(
                OUTPUT_FILE,
                low_memory=False
            )

            combined = pd.concat([existing, df])

            combined.to_csv(
                OUTPUT_FILE,
                index=False
            )

        else:

            df.to_csv(
                OUTPUT_FILE,
                index=False
            )

    except Exception as e:

        print("Save error:", e)

# =========================
# 🔹 MAIN COLLECTION LOOP
# =========================

def start_collection():

    print("\n==============================")
    print("ADVANCED TELEMETRY COLLECTOR")
    print("==============================\n")

    print(f"Operating System: {SYSTEM}")

    print(f"Saving to: {OUTPUT_FILE}")

    print(f"Monitoring path: {MONITOR_PATH}")

    print(f"Collection Interval: {COLLECTION_INTERVAL} sec\n")

    # Packet Sniffer Thread
    sniffer_thread = threading.Thread(

        target=packet_sniffer,

        daemon=True

    )

    sniffer_thread.start()

    # File Monitoring
    start_file_monitor()

    while True:

        try:

            logs_df = collect_all_logs()

            save_logs(logs_df)

            print(

                f"[{datetime.now()}] "

                f"Collected {len(logs_df)} logs"

            )

            time.sleep(COLLECTION_INTERVAL)

        except KeyboardInterrupt:

            print("\nCollector stopped.")

            break

        except Exception as e:

            print("Collection error:", e)

# =========================
# 🔹 MAIN
# =========================

if __name__ == "__main__":

    start_collection()
