import csv
import os
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import yaml
from netmiko import ConnectHandler

PLAYBOOK = "deploy_golden.yaml"
INVENTORY_FILE = "inventory.yaml"
STATE_FILE = "desired_state.yaml"

CSV_COLUMNS = [
    "timestamp",
    "cycle",
    "device",
    "code",
    "item",
    "expected",
    "actual",
    "status",
    "action",
]


def load_policy(path=STATE_FILE):
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def load_inventory(path=INVENTORY_FILE):
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}

    if "devices" in data:
        return data["devices"]

    # Fallback jika format inventory.yaml memakai struktur Ansible groups (all.children)
    devices = []
    children = data.get("all", {}).get("children", {})
    for group_name, group_data in children.items():
        role = "router" if "router" in group_name.lower() else "switch"
        hosts = (group_data or {}).get("hosts", {}) or {}
        for host_name, host_vars in hosts.items():
            host_vars = host_vars or {}
            devices.append(
                {
                    "name": host_name,
                    "role": role,
                    "netmiko": {
                        "device_type": "cisco_ios",
                        "host": host_vars.get("ansible_host", host_name),
                        "username": host_vars.get("ansible_user", "admin"),
                        "password": host_vars.get("ansible_password", "admin"),
                        "secret": host_vars.get("ansible_become_password", ""),
                    },
                }
            )
    return devices


def check_hostname(prompt, expected_hostname):
    actual = (prompt or "").strip().rstrip("#>")
    ok = actual == expected_hostname
    return {
        "code": "GS-01",
        "item": "hostname",
        "expected": expected_hostname,
        "actual": actual if actual else "missing",
        "status": "COMPLIANT" if ok else "DRIFT",
    }


def check_syslog(running_cfg, syslog_ip):
    pattern = rf"^\s*logging host\s+{re.escape(str(syslog_ip))}\b"
    ok = re.search(pattern, running_cfg or "", re.M) is not None
    return {
        "code": "GS-02",
        "item": "syslog",
        "expected": f"logging host {syslog_ip}",
        "actual": f"logging host {syslog_ip}" if ok else "missing",
        "status": "COMPLIANT" if ok else "DRIFT",
    }


def check_loopback(running_cfg, lb_policy):
    name = lb_policy["name"]
    ip = lb_policy["ip"]
    desc = lb_policy["description"]
    block_match = re.search(
        rf"^interface {re.escape(name)}\r?\n(.*?)(?=^interface |^end|\Z)",
        running_cfg or "",
        re.S | re.M,
    )
    if not block_match:
        return {
            "code": "GS-03",
            "item": name,
            "expected": f"up, {ip}, {desc}",
            "actual": "missing",
            "status": "DRIFT",
        }
    block = block_match.group(1)
    is_shutdown = re.search(r"^\s*shutdown\s*$", block, re.M) is not None
    has_ip = ip in block
    has_desc = desc in block
    ok = (not is_shutdown) and has_ip and has_desc
    reasons = []
    if is_shutdown:
        reasons.append("shutdown")
    if not has_ip:
        reasons.append("ip mismatch")
    if not has_desc:
        reasons.append("description mismatch")
    actual = "up + ip + description" if ok else ", ".join(reasons)
    return {
        "code": "GS-03",
        "item": name,
        "expected": f"up, {ip}, {desc}",
        "actual": actual,
        "status": "COMPLIANT" if ok else "DRIFT",
    }


def check_vlan(vlan_brief, vlan_id, vlan_name):
    match = re.search(rf"^\s*{int(vlan_id)}\s+(\S+)\s+", vlan_brief or "", re.M)
    if not match:
        return {
            "code": "GS-04",
            "item": f"VLAN {vlan_id}",
            "expected": vlan_name,
            "actual": "missing",
            "status": "DRIFT",
        }
    actual_name = match.group(1)
    ok = actual_name == vlan_name
    return {
        "code": "GS-04",
        "item": f"VLAN {vlan_id}",
        "expected": vlan_name,
        "actual": actual_name if ok else f"renamed to {actual_name}",
        "status": "COMPLIANT" if ok else "DRIFT",
    }


def poll_device(dev, policy):
    xyz = str(policy["npm_xyz"])
    syslog_ip = policy["syslog_server"]
    name = dev["name"]
    role = dev.get("role", "switch")
    expected_hostname = f"{name}-{xyz}"
    conn_params = dict(dev["netmiko"])

    try:
        with ConnectHandler(**conn_params) as conn:
            if conn_params.get("secret"):
                conn.enable()
            prompt = conn.find_prompt()
            run_cfg = conn.send_command("show running-config")
            checks = [
                check_hostname(prompt, expected_hostname),
                check_syslog(run_cfg, syslog_ip),
            ]
            if role == "router":
                checks.append(check_loopback(run_cfg, policy["router_policy"]["loopback"]))
            else:
                vlan_cfg = policy["switch_policy"]["critical_vlan"]
                vlan_out = conn.send_command("show vlan brief")
                checks.append(check_vlan(vlan_out, vlan_cfg["id"], vlan_cfg["name"]))
        return {"device": name, "unreachable": False, "checks": checks}
    except Exception as exc:
        return {
            "device": name,
            "unreachable": True,
            "error": str(exc),
            "checks": [
                {
                    "code": "CONN",
                    "item": "ssh",
                    "expected": "reachable",
                    "actual": f"UNREACHABLE: {exc}",
                    "status": "UNREACHABLE",
                }
            ],
        }


def poll_all(devices, policy):
    max_workers = max(1, len(devices))
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [pool.submit(poll_device, dev, policy) for dev in devices]
        return [f.result() for f in futures]


def run_ansible(hosts, playbook=PLAYBOOK, inventory=INVENTORY_FILE, timeout=300):
    env = os.environ.copy()
    env["ANSIBLE_HOST_KEY_CHECKING"] = "False"
    cmd = [
        "ansible-playbook",
        "-i",
        inventory,
        playbook,
        "--limit",
        ",".join(hosts),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    recap = (
        proc.stdout.split("PLAY RECAP")[-1].strip()
        if "PLAY RECAP" in proc.stdout
        else proc.stderr.strip()
    )
    return proc.returncode, recap, " ".join(cmd)


def ensure_csv(csv_path):
    if not os.path.exists(csv_path):
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(CSV_COLUMNS)


def append_report(report_path, text):
    with open(report_path, "a", encoding="utf-8") as f:
        f.write(text + "\n")


def main():
    policy = load_policy()
    devices = load_inventory()
    xyz = str(policy["npm_xyz"])
    poll_interval = int(policy["guardian"]["poll_interval"])
    max_attempts = int(policy["guardian"]["max_heal_attempts"])

    csv_path = f"monitoring_log_{xyz}.csv"
    report_path = f"incident_report_{xyz}.md"
    ensure_csv(csv_path)

    cycle = 0
    incident = None
    prev_drifted_keys = set()

    print(f"[GUARDIAN-{xyz}] monitoring {[d['name'] for d in devices]} every {poll_interval}s")

    while True:
        cycle += 1
        now_dt = datetime.now()
        ts = now_dt.strftime("%Y-%m-%d %H:%M:%S")
        t0 = time.monotonic()
        results = poll_all(devices, policy)
        elapsed = time.monotonic() - t0

        drifted_rows = []
        drifted_devices = []
        any_unreachable = False
        current_drifted_keys = set()

        print(f"[{ts}] cycle {cycle} (polled {len(results)} devices in {elapsed:.1f}s)")
        for res in results:
            dev_name = res["device"]
            if res["unreachable"]:
                any_unreachable = True
                print(f"  [UNREACHABLE] {dev_name}: {res['error']}")
                continue
            for chk in res["checks"]:
                key = (dev_name, chk["code"])
                status = chk["status"]
                if status == "DRIFT":
                    current_drifted_keys.add(key)
                    drifted_rows.append((dev_name, chk))
                    if dev_name not in drifted_devices:
                        drifted_devices.append(dev_name)
                    print(
                        f"  [DRIFT] {dev_name} {chk['code']} {chk['item']}: "
                        f"expected {chk['expected']}, actual {chk['actual']}"
                    )
                else:
                    print(f"  [OK] {dev_name} {chk['code']} {chk['item']}")

        rows_to_write = []
        if drifted_rows:
            if incident is None:
                incident = {
                    "id": cycle,
                    "start_dt": now_dt,
                    "start_ts": ts,
                    "attempts": 0,
                    "escalated_reported": False,
                }
                table_lines = [
                    f"## Incident #{incident['id']} detected {ts}",
                    "| Device | Code | Item | Actual |",
                    "| --- | --- | --- | --- |",
                ]
                for dev_name, chk in drifted_rows:
                    table_lines.append(
                        f"| {dev_name} | {chk['code']} | {chk['item']} | {chk['actual']} |"
                    )
                append_report(report_path, "\n".join(table_lines))

            if incident["attempts"] < max_attempts:
                incident["attempts"] += 1
                attempt_no = incident["attempts"]
                print(
                    f"  [AUTO-HEAL] attempt {attempt_no}/{max_attempts}: "
                    f"{PLAYBOOK} --limit {','.join(drifted_devices)}"
                )
                rc, recap, cmd_str = run_ansible(drifted_devices)
                append_report(
                    report_path,
                    f"### Remediation attempt {attempt_no}\n`{cmd_str}` exit {rc}\n```\n{recap}\n```",
                )
                row_action = "TRIGGER_ANSIBLE"
            else:
                print("  [ESCALATE] auto-heal limit reached, waiting for a human")
                if not incident["escalated_reported"]:
                    append_report(
                        report_path,
                        f"### Escalation ({ts})\nStill drifting after {max_attempts} remediation attempts.",
                    )
                    incident["escalated_reported"] = True
                row_action = "ESCALATE_HUMAN"

            for res in results:
                dev_name = res["device"]
                for chk in res["checks"]:
                    status = chk["status"]
                    action = row_action if status == "DRIFT" else "NONE"
                    rows_to_write.append(
                        [
                            ts,
                            cycle,
                            dev_name,
                            chk["code"],
                            chk["item"],
                            chk["expected"],
                            chk["actual"],
                            status,
                            action,
                        ]
                    )
        else:
            recovered_now = incident is not None and not any_unreachable
            if recovered_now:
                ttr = int(round((now_dt - incident["start_dt"]).total_seconds()))
                print(f"  [RECOVERED] incident #{incident['id']} closed, time to recover {ttr}s")
                append_report(
                    report_path,
                    f"### Verified recovered ({ts})\nTime to recover: {ttr} s after {incident['attempts']} attempt(s).\n",
                )
                incident = None

            for res in results:
                dev_name = res["device"]
                for chk in res["checks"]:
                    key = (dev_name, chk["code"])
                    status = chk["status"]
                    if recovered_now and key in prev_drifted_keys and status == "COMPLIANT":
                        action = "VERIFIED_RECOVERED"
                    else:
                        action = "NONE"
                    rows_to_write.append(
                        [
                            ts,
                            cycle,
                            dev_name,
                            chk["code"],
                            chk["item"],
                            chk["expected"],
                            chk["actual"],
                            status,
                            action,
                        ]
                    )

        prev_drifted_keys = current_drifted_keys
        with open(csv_path, "a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerows(rows_to_write)

        time.sleep(poll_interval)


if __name__ == "__main__":
    main()