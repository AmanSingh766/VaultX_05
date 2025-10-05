import os
import json
from datetime import datetime
from plyer import notification

LOG_FOLDER = "logs"
LOG_FILE = os.path.join(LOG_FOLDER, "activity_log.json")

# Ensure logs folder exists
if not os.path.exists(LOG_FOLDER):
    os.makedirs(LOG_FOLDER)

# Ensure JSON log file exists
if not os.path.exists(LOG_FILE):
    with open(LOG_FILE, "w") as f:
        json.dump([], f)

def log_activity(action, filename, ip_address="Unknown"):
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    log_entry = {
        "time": timestamp,
        "action": action,
        "file": filename,
        "ip_address": ip_address
    }

    # Append log to JSON file
    with open(LOG_FILE, "r+") as log:
        logs = json.load(log)
        logs.append(log_entry)
        log.seek(0)
        json.dump(logs, log, indent=4)

    # Send notification alert
    notification.notify(
        title="VaultX4 Alert 🚨",
        message=f"{action}: {filename}",
        timeout=5
    )

    print(f"[LOGGED] {timestamp} | {action} | {filename} | {ip_address}")

def read_logs():
    if not os.path.exists(LOG_FILE):
        return []
    
    with open(LOG_FILE, "r") as log:
        return json.load(log)
