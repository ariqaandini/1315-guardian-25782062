import csv
import os
import subprocess
import time
from datetime import datetime
import yaml
from netmiko import ConnectHandler

PLAYBOOK = "deploy_golden.yaml"
DESIRED_FILE = "desired_state.yaml"
HOSTS_FILE = "hosts.ini"
LOG_FILE = "guardian_log.csv"
CYCLES = 2
INTERVAL_SECONDS = 5

DEVICES = [
    {
        "name": "Router-062",
        "device_type": "cisco_ios",
        "host": "192.168.62.2",
        "username": "ariqa",
        "password": "ariqa",
        "secret": "ariqa",
    },
    {
        "name": "Switch-062",
        "device_type": "cisco_ios",
        "host": "192.168.62.2",
        "username": "ariqa",
        "password": "ariqa",
        "secret": "ariqa",
    },
]


def load_desired_state(path):
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def ensure_csv_header(path):
    if not os.path.exists(path):
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["timestamp", "cycle", "device", "status", "detail"])


def check_device(dev, desired):
    conn = None
    try:
        conn = ConnectHandler(
            device_type=dev["device_type"],
            host=dev["host"],
            username=dev["username"],
            password=dev["password"],
            secret=dev["secret"],
            timeout=15,
        )
        conn.enable()
        running_cfg = conn.send_command("show running-config")
        expected_hostname = desired.get("hostname") if isinstance(desired, dict) else None
        if expected_hostname and f"hostname {expected_hostname}" not in running_cfg:
            return False, f"Drift detected: missing hostname {expected_hostname}"
        return True, "OK - state matches"
    except Exception as exc:
        return False, f"ERROR: {exc}"
    finally:
        if conn:
            conn.disconnect()


def run_remediation():
    env = os.environ.copy()
    env["ANSIBLE_HOST_KEY_CHECKING"] = "False"
    env["ANSIBLE_COLLECTIONS_PATHS"] = "/root/.ansible/collections"
    cmd = ["ansible-playbook", "-i", HOSTS_FILE, PLAYBOOK]
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    return res.returncode == 0


def main():
    desired = load_desired_state(DESIRED_FILE)
    ensure_csv_header(LOG_FILE)

    for cycle in range(1, CYCLES + 1):
        print(f"=== Cycle {cycle}/{CYCLES} ===")
        for dev in DEVICES:
            ok, detail = check_device(dev, desired)
            if not ok and detail.startswith("Drift"):
                fixed = run_remediation()
                status = "REMEDIATED" if fixed else "FAILED"
                detail = f"{detail} | remediation_ok={fixed}"
            else:
                status = "OK" if ok else "ERROR"

            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            print(f"[{ts}] Cycle {cycle} | {dev['name']} -> {status}: {detail}")

            with open(LOG_FILE, "a", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow([ts, cycle, dev["name"], status, detail])

        if cycle < CYCLES:
            time.sleep(INTERVAL_SECONDS)


if __name__ == "__main__":
    main()