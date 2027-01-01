#!/usr/bin/env python3
"""Ahara NAS management & observability API (loopback behind Nginx mTLS).

Fronted by Nginx on :8440 which verifies the client certificate against the
household private CA and admits only `spiffe://ahara/appliance/trust`, passing
the verified operator identity in `x-actor`.

Pure Python 3 standard library: zero third-party runtime dependencies, fast
startup, strict input validation, and JSONL audit logging for every mutation.
"""

from __future__ import annotations

import base64
import datetime
import json
import os
import re
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


CONFIG = {
    "listen_host": os.environ.get("NAS_API_HOST", "127.0.0.1"),
    "listen_port": int(os.environ.get("NAS_API_PORT", "9702")),
    "pool": os.environ.get("NAS_ZFS_POOL", "data"),
    "vm_url": os.environ.get("NAS_VM_URL", "http://127.0.0.1:8428"),
    "vmalert_url": os.environ.get("NAS_VMALERT_URL", "http://127.0.0.1:8880"),
    "alertmanager_url": os.environ.get("NAS_ALERTMANAGER_URL", "http://127.0.0.1:9093"),
    "loki_url": os.environ.get("NAS_LOKI_URL", "http://127.0.0.1:3100"),
    "kubeconfig": os.environ.get("NAS_KUBECONFIG", "/etc/rancher/k3s/k3s.yaml"),
    "audit_log": os.environ.get("NAS_AUDIT_LOG", "/var/lib/ahara-nas/console-audit.jsonl"),
    "backup_state": os.environ.get("NAS_BACKUP_STATE", "/var/lib/ahara-nas/last-backup.json"),
    "backup_dir": os.environ.get("NAS_BACKUP_DIR", "/var/lib/ahara-nas/backups"),
    "backup_repo": os.environ.get("NAS_BACKUP_REPO", "s3:ahara-nas-backups/restic"),
    "sulion_url": os.environ.get("NAS_SULION_URL", "http://127.0.0.1:30080"),
    "update_state": os.environ.get("NAS_UPDATE_STATE", "/var/lib/nas-update/status.json"),
    "topology_file": os.environ.get("NAS_TOPOLOGY_FILE", ""),
    "pg_port": int(os.environ.get("NAS_PG_PORT", "5432")),
}

SAFE_SNAP_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SAFE_K8S_NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")
SAFE_DEVICE_RE = re.compile(r"^/dev/(sd[a-z]{1,2}|nvme\d+n\d+)$")

TRACKED_UNITS = [
    "postgresql.service",
    "k3s.service",
    "samba-smbd.service",
    "nginx.service",
    "victoriametrics.service",
    "vmagent.service",
    "vmalert.service",
    "alertmanager.service",
    "nas-alert-ses-bridge.service",
    "loki.service",
    "tempo.service",
    "influxdb2.service",
    "alloy.service",
    "smartd.service",
    "zfs-zed.service",
    "prometheus-node-exporter.service",
    "prometheus-smartctl-exporter.service",
    "prometheus-ipmi-exporter.service",
    "prometheus-postgres-exporter.service",
    "prometheus-zfs-exporter.service",
]

MAINTENANCE_TIMERS = [
    ("zfs-scrub-{pool}.timer", "zfs-scrub-{pool}.service", "ZFS Pool Scrub", True),
    ("zfs-trim.timer", "zfs-trim.service", "ZFS SSD TRIM", True),
    ("pg-prune-engineering-quality.timer", "pg-prune-engineering-quality.service", "Engineering Quality DB Retention Prune", True),
    ("nas-update.timer", "nas-update.service", "NixOS Release Pull & Health Gate", True),
    ("nix-gc.timer", "nix-gc.service", "Nix Store Garbage Collection", True),
    ("ahara-enroll.timer", "ahara-enroll.service", "Machine Identity & Wildcard Cert Renewal", True),
    ("nas-heartbeat.timer", "nas-heartbeat.service", "CloudWatch Dead Man's Switch Heartbeat", False),
    ("zfs-snapshot-hourly.timer", "zfs-snapshot-hourly.service", "ZFS Hourly Snapshots", False),
    ("zfs-snapshot-daily.timer", "zfs-snapshot-daily.service", "ZFS Daily Snapshots", False),
]

RESTIC_TARGETS = [
    ("obs-loki", "Loki Forensic Logs", "Every 6h", "28×6h · 30d · 3m"),
    ("pg-broker", "Sulion Broker DB & Master Key", "Every 3d", "8 recent · 4w · 3m"),
    ("pg-quality", "Engineering Quality DB", "Weekly (Sun)", "4w · 3m"),
    ("obs-metrics", "VictoriaMetrics & Sensors-Long", "Weekly (Sun)", "4w · 3m"),
    ("ops-meta", "ZFS Layout, Machine & K3s Metadata", "Weekly (Sun)", "4w · 6m"),
    ("music", "Music Library (/mnt/data/shares/music)", "Weekly (Sat)", "4w · 3m"),
    ("prune", "Restic Retention & Prune", "Weekly (Mon)", "Applies policy & compacts"),
]


def run_cmd(cmd: list[str], timeout: int = 15) -> tuple[int, str, str]:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return res.returncode, res.stdout, res.stderr
    except FileNotFoundError:
        return 127, "", f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"command timed out after {timeout}s"
    except Exception as exc:
        return 1, "", str(exc)


def http_json(url: str, method: str = "GET", payload: Any = None, timeout: int = 8) -> tuple[int, Any]:
    data = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw.strip() else None
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except Exception:
            body = {"error": raw or str(exc)}
        return exc.code, body
    except Exception as exc:
        return 503, {"error": str(exc)}


def append_audit(actor: str, action: str, target: str, status: str, detail: str = "") -> None:
    entry = {
        "at": int(time.time()),
        "actor": actor or "unknown",
        "action": action,
        "target": target,
        "status": status,
        "detail": detail,
    }
    path = CONFIG["audit_log"]
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
    except Exception:
        pass


def read_audit(limit: int = 200) -> list[dict[str, Any]]:
    path = CONFIG["audit_log"]
    if not os.path.isfile(path):
        return []
    entries: list[dict[str, Any]] = []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except Exception:
                    continue
    except Exception:
        return []
    return list(reversed(entries[-limit:]))


def read_json_file(path: str) -> dict[str, Any] | None:
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return None


def vm_instant(expr: str) -> list[dict[str, Any]]:
    qs = urllib.parse.urlencode({"query": expr})
    status, data = http_json(f"{CONFIG['vm_url']}/api/v1/query?{qs}", timeout=5)
    if status == 200 and isinstance(data, dict) and data.get("status") == "success":
        return data.get("data", {}).get("result", [])
    return []


def vm_scalar(expr: str) -> float | None:
    res = vm_instant(expr)
    if not res:
        return None
    try:
        return float(res[0]["value"][1])
    except Exception:
        return None


# ---- ZFS -------------------------------------------------------------------


def parse_zpool_status(raw: str) -> dict[str, Any]:
    pool_name = CONFIG["pool"]
    state = "UNKNOWN"
    scan = ""
    errors_line = ""
    vdevs: list[dict[str, Any]] = []

    m_pool = re.search(r"^\s*pool:\s*(\S+)", raw, re.MULTILINE)
    if m_pool:
        pool_name = m_pool.group(1)
    m_state = re.search(r"^\s*state:\s*(\S+)", raw, re.MULTILINE)
    if m_state:
        state = m_state.group(1)
    m_scan = re.search(r"^\s*scan:\s*(.+?)(?=\n\S|\nconfig:|\Z)", raw, re.MULTILINE | re.DOTALL)
    if m_scan:
        scan = re.sub(r"\s+", " ", m_scan.group(1)).strip()
    m_err = re.search(r"^\s*errors:\s*(.+)", raw, re.MULTILINE)
    if m_err:
        errors_line = m_err.group(1).strip()

    in_config = False
    for line in raw.splitlines():
        if re.match(r"^\s*NAME\s+STATE\s+READ\s+WRITE\s+CKSUM", line):
            in_config = True
            continue
        if in_config:
            if not line.strip() or line.startswith("errors:"):
                in_config = False
                continue
            stripped = line.lstrip(" \t")
            indent = len(line) - len(stripped)
            cols = stripped.split()
            if len(cols) >= 5 and cols[2].isdigit() and cols[3].isdigit() and cols[4].isdigit():
                vdevs.append(
                    {
                        "name": cols[0],
                        "state": cols[1],
                        "read_errors": int(cols[2]),
                        "write_errors": int(cols[3]),
                        "cksum_errors": int(cols[4]),
                        "indent": indent,
                        "note": " ".join(cols[5:]) if len(cols) > 5 else "",
                    }
                )
    return {
        "name": pool_name,
        "state": state,
        "scan": scan,
        "errors": errors_line,
        "vdevs": vdevs,
    }


def read_zfs_arc() -> dict[str, Any]:
    path = "/proc/spl/kstat/zfs/arcstats"
    stats: dict[str, int] = {}
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                for line in fh:
                    cols = line.split()
                    if len(cols) == 3 and cols[2].isdigit():
                        stats[cols[0]] = int(cols[2])
        except Exception:
            pass
    hits = stats.get("hits", 0)
    misses = stats.get("misses", 0)
    total = hits + misses
    hit_ratio = round((hits / total) * 100.0, 2) if total > 0 else None
    return {
        "size_bytes": stats.get("size"),
        "max_bytes": stats.get("c_max"),
        "hit_ratio_pct": hit_ratio,
        "hits": hits,
        "misses": misses,
    }


def get_zfs_data() -> dict[str, Any]:
    pool = CONFIG["pool"]
    pools: list[dict[str, Any]] = []
    rc, out, _ = run_cmd(["zpool", "list", "-H", "-p", "-o", "name,size,alloc,free,frag,cap,health,altroot"])
    if rc == 0 and out.strip():
        for line in out.strip().splitlines():
            cols = line.split("\t")
            if len(cols) >= 7:
                pname = cols[0]
                rc_s, st_out, _ = run_cmd(["zpool", "status", "-p", pname])
                parsed = parse_zpool_status(st_out) if rc_s == 0 else {"name": pname, "state": cols[6], "scan": "", "errors": "", "vdevs": []}
                pools.append(
                    {
                        "name": pname,
                        "size_bytes": int(cols[1]) if cols[1].isdigit() else 0,
                        "alloc_bytes": int(cols[2]) if cols[2].isdigit() else 0,
                        "free_bytes": int(cols[3]) if cols[3].isdigit() else 0,
                        "frag_pct": int(cols[4].rstrip("%")) if cols[4].rstrip("%").isdigit() else 0,
                        "cap_pct": int(cols[5].rstrip("%")) if cols[5].rstrip("%").isdigit() else 0,
                        "health": cols[6],
                        "scan": parsed["scan"],
                        "errors": parsed["errors"],
                        "vdevs": parsed["vdevs"],
                    }
                )

    snapshots: list[dict[str, Any]] = []
    snap_counts: dict[str, int] = {}
    rc_sn, sn_out, _ = run_cmd(["zfs", "list", "-H", "-p", "-t", "snapshot", "-o", "name,used,refer,creation", "-r", pool])
    if rc_sn == 0 and sn_out.strip():
        for line in sn_out.strip().splitlines():
            cols = line.split("\t")
            if len(cols) == 4 and "@" in cols[0]:
                ds, short = cols[0].split("@", 1)
                snap_counts[ds] = snap_counts.get(ds, 0) + 1
                snapshots.append(
                    {
                        "name": cols[0],
                        "dataset": ds,
                        "short_name": short,
                        "used_bytes": int(cols[1]) if cols[1].isdigit() else 0,
                        "refer_bytes": int(cols[2]) if cols[2].isdigit() else 0,
                        "creation": int(cols[3]) if cols[3].isdigit() else 0,
                    }
                )
    snapshots.sort(key=lambda s: s["creation"], reverse=True)

    datasets: list[dict[str, Any]] = []
    rc_ds, ds_out, _ = run_cmd(
        [
            "zfs",
            "list",
            "-H",
            "-p",
            "-t",
            "filesystem",
            "-o",
            "name,mountpoint,mounted,used,refer,avail,compressratio,compression,recordsize,com.sun:auto-snapshot",
            "-r",
            pool,
        ]
    )
    if rc_ds == 0 and ds_out.strip():
        for line in ds_out.strip().splitlines():
            cols = line.split("\t")
            if len(cols) >= 10:
                dname = cols[0]
                datasets.append(
                    {
                        "name": dname,
                        "mountpoint": cols[1],
                        "mounted": cols[2] == "yes",
                        "used_bytes": int(cols[3]) if cols[3].isdigit() else 0,
                        "refer_bytes": int(cols[4]) if cols[4].isdigit() else 0,
                        "avail_bytes": int(cols[5]) if cols[5].isdigit() else 0,
                        "compressratio": cols[6],
                        "compression": cols[7],
                        "recordsize": cols[8],
                        "auto_snapshot": cols[9] == "true",
                        "snapshot_count": snap_counts.get(dname, 0),
                    }
                )

    return {
        "available": len(pools) > 0,
        "pools": pools,
        "datasets": datasets,
        "snapshots": snapshots[:500],
        "arc": read_zfs_arc(),
    }


# ---- SMART Disks & IPMI Hardware -------------------------------------------


def parse_smartctl_disk(dev: str, raw: dict[str, Any]) -> dict[str, Any]:
    attrs: dict[str, int] = {}
    for entry in raw.get("ata_smart_attributes", {}).get("table", []):
        name = entry.get("name", "")
        raw_val = entry.get("raw", {}).get("value")
        if name and isinstance(raw_val, int):
            attrs[name] = raw_val
        if name in ("Wear_Leveling_Count", "Media_Wearout_Indicator") and isinstance(entry.get("value"), int):
            attrs["_wear_remaining"] = entry["value"]

    nvme = raw.get("nvme_smart_health_information_log", {})
    wear_pct = nvme.get("percentage_used")
    if wear_pct is None and "_wear_remaining" in attrs:
        wear_pct = max(0, min(100, 100 - attrs["_wear_remaining"]))

    temp = raw.get("temperature", {}).get("current")
    if temp is None:
        temp = nvme.get("temperature")

    poh = raw.get("power_on_time", {}).get("hours")
    if poh is None:
        poh = nvme.get("power_on_hours")

    tests = []
    for t in raw.get("ata_smart_self_test_log", {}).get("standard", {}).get("table", [])[:10]:
        tests.append(
            {
                "type": t.get("type", {}).get("string", ""),
                "status": t.get("status", {}).get("string", ""),
                "passed": bool(t.get("status", {}).get("passed", True)),
                "lifetime_hours": t.get("lifetime_hours"),
            }
        )

    return {
        "device": dev,
        "model": raw.get("model_name") or raw.get("scsi_model_name") or "Unknown",
        "serial": raw.get("serial_number") or "",
        "protocol": raw.get("device", {}).get("protocol") or "",
        "capacity_bytes": raw.get("user_capacity", {}).get("bytes") or 0,
        "smart_passed": raw.get("smart_status", {}).get("passed"),
        "temperature_c": temp,
        "power_on_hours": poh,
        "wear_pct": wear_pct,
        "reallocated": attrs.get("Reallocated_Sector_Ct", 0),
        "pending": attrs.get("Current_Pending_Sector", 0),
        "uncorrectable": attrs.get("Offline_Uncorrectable", nvme.get("media_errors", 0)),
        "crc_errors": attrs.get("UDMA_CRC_Error_Count", 0),
        "self_tests": tests,
    }


def scan_smart_devices() -> list[str]:
    rc, out, _ = run_cmd(["smartctl", "--scan-open", "-j"], timeout=10)
    devices: list[str] = []
    if rc in (0, 4) and out.strip():
        try:
            data = json.loads(out)
            for item in data.get("devices", []):
                name = item.get("name", "")
                if SAFE_DEVICE_RE.match(name):
                    devices.append(name)
        except Exception:
            pass
    return sorted(set(devices))


def get_disks_data() -> dict[str, Any]:
    disks = []
    for dev in scan_smart_devices():
        rc, out, _ = run_cmd(["smartctl", "-a", "-j", dev], timeout=15)
        if out.strip():
            try:
                parsed = parse_smartctl_disk(dev, json.loads(out))
                disks.append(parsed)
            except Exception:
                disks.append({"device": dev, "model": "Parse error", "smart_passed": None})
    return {"disks": disks}


def parse_ipmi_sdr(raw: str) -> list[dict[str, Any]]:
    sensors = []
    for line in raw.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 5:
            continue
        name, _id, status, _entity, reading = parts[0], parts[1], parts[2], parts[3], parts[4]
        val: float | None = None
        unit = ""
        m = re.match(r"^(-?\d+(?:\.\d+)?)\s*(.*)$", reading)
        if m:
            val = float(m.group(1))
            unit = m.group(2).strip()
        lname = name.lower()
        lunit = unit.lower()
        if "watt" in lunit or "pwr" in lname or "power" in lname or "psu" in lname:
            cat = "power"
        elif "degree" in lunit or "temp" in lname:
            cat = "temperature"
        elif "rpm" in lunit or "fan" in lname:
            cat = "fan"
        elif "volt" in lunit or lname.startswith("v") or "12v" in lname or "5v" in lname or "3.3v" in lname:
            cat = "voltage"
        else:
            cat = "other"
        sensors.append(
            {
                "name": name,
                "status": status,
                "reading": reading,
                "value": val,
                "unit": unit,
                "category": cat,
            }
        )
    return sensors


def read_edac_counts() -> dict[str, Any]:
    base = "/sys/devices/system/edac/mc"
    controllers = []
    total_ce = 0
    total_ue = 0
    if os.path.isdir(base):
        for entry in sorted(os.listdir(base)):
            if not entry.startswith("mc"):
                continue
            mc_dir = os.path.join(base, entry)
            ce = 0
            ue = 0
            try:
                with open(os.path.join(mc_dir, "ce_count"), "r", encoding="utf-8") as fh:
                    ce = int(fh.read().strip())
                with open(os.path.join(mc_dir, "ue_count"), "r", encoding="utf-8") as fh:
                    ue = int(fh.read().strip())
            except Exception:
                continue
            total_ce += ce
            total_ue += ue
            controllers.append({"controller": entry, "correctable": ce, "uncorrectable": ue})
    return {
        "available": len(controllers) > 0,
        "correctable_total": total_ce,
        "uncorrectable_total": total_ue,
        "controllers": controllers,
    }


def get_hardware_data() -> dict[str, Any]:
    ipmi_available = os.path.exists("/dev/ipmi0")
    sensors: list[dict[str, Any]] = []
    sel: list[dict[str, str]] = []
    if ipmi_available:
        rc, out, _ = run_cmd(["ipmitool", "sdr", "elist", "full"], timeout=15)
        if rc == 0:
            sensors = parse_ipmi_sdr(out)
        rc_sel, sel_out, _ = run_cmd(["ipmitool", "sel", "elist", "last", "50"], timeout=15)
        if rc_sel == 0:
            for line in sel_out.splitlines():
                parts = [p.strip() for p in line.split("|")]
                if len(parts) >= 5:
                    sel.append(
                        {
                            "id": parts[0],
                            "date": parts[1],
                            "time": parts[2],
                            "sensor": parts[3],
                            "event": " | ".join(parts[4:]),
                        }
                    )
            sel.reverse()

    power_watts = None
    for s in sensors:
        if s["category"] == "power" and s["value"] is not None and "watt" in s["unit"].lower():
            power_watts = (power_watts or 0.0) + s["value"]

    cpu_model = ""
    if os.path.isfile("/proc/cpuinfo"):
        try:
            with open("/proc/cpuinfo", "r", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("model name"):
                        cpu_model = line.split(":", 1)[1].strip()
                        break
        except Exception:
            pass

    return {
        "ipmi_available": ipmi_available,
        "power_watts": power_watts,
        "sensors": sensors,
        "sel": sel,
        "edac": read_edac_counts(),
        "cpu_model": cpu_model,
        "cpu_cores": os.cpu_count() or 0,
    }


# ---- K3s Cluster -----------------------------------------------------------


class K3sClient:
    def __init__(self, kubeconfig_path: str):
        self.path = kubeconfig_path
        self._server: str | None = None
        self._ca_file: str | None = None
        self._cert_file: str | None = None
        self._key_file: str | None = None
        self._token: str | None = None
        self._mtime: float = 0.0

    def _load(self) -> bool:
        if not os.path.isfile(self.path):
            return False
        st = os.stat(self.path)
        if self._server and st.st_mtime == self._mtime:
            return True
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                text = fh.read()
        except Exception:
            return False

        def extract(key: str) -> str | None:
            m = re.search(rf"^\s*{re.escape(key)}:\s*(\S+)", text, re.MULTILINE)
            return m.group(1).strip("'\"") if m else None

        server = extract("server")
        ca_b64 = extract("certificate-authority-data")
        cert_b64 = extract("client-certificate-data")
        key_b64 = extract("client-key-data")
        token = extract("token")
        if not server or not ca_b64:
            return False

        tmp_dir = tempfile.mkdtemp(prefix="nas-k3s-tls-")
        os.chmod(tmp_dir, 0o700)
        ca_file = os.path.join(tmp_dir, "ca.crt")
        with open(ca_file, "wb") as fh:
            fh.write(base64.b64decode(ca_b64))
        self._ca_file = ca_file
        if cert_b64 and key_b64:
            cert_file = os.path.join(tmp_dir, "client.crt")
            key_file = os.path.join(tmp_dir, "client.key")
            with open(cert_file, "wb") as fh:
                fh.write(base64.b64decode(cert_b64))
            with open(key_file, "wb") as fh:
                fh.write(base64.b64decode(key_b64))
            os.chmod(key_file, 0o600)
            self._cert_file = cert_file
            self._key_file = key_file
        self._token = token
        self._server = server.rstrip("/")
        self._mtime = st.st_mtime
        return True

    def request(
        self,
        path: str,
        method: str = "GET",
        body: Any = None,
        content_type: str = "application/json",
        raw_text: bool = False,
        timeout: int = 10,
    ) -> tuple[int, Any]:
        if not self._load() or not self._server:
            return 503, {"error": "K3s kubeconfig unavailable"}
        ctx = ssl.create_default_context(cafile=self._ca_file)
        if self._cert_file and self._key_file:
            ctx.load_cert_chain(certfile=self._cert_file, keyfile=self._key_file)
        headers: dict[str, str] = {}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = content_type
        url = f"{self._server}{path}"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                if raw_text:
                    return resp.status, raw
                return resp.status, json.loads(raw) if raw.strip() else None
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            if raw_text:
                return exc.code, raw
            try:
                return exc.code, json.loads(raw)
            except Exception:
                return exc.code, {"error": raw or str(exc)}
        except Exception as exc:
            return 503, {"error": str(exc)}


K3S = K3sClient(CONFIG["kubeconfig"])


def get_k3s_data() -> dict[str, Any]:
    st_ns, ns_doc = K3S.request("/api/v1/namespaces")
    if st_ns != 200 or not isinstance(ns_doc, dict):
        return {"available": False, "error": (ns_doc or {}).get("error", "K3s unreachable"), "namespaces": [], "deployments": [], "pods": [], "events": []}

    namespaces = [item["metadata"]["name"] for item in ns_doc.get("items", [])]

    # Live per-pod CPU & memory from bare-metal VictoriaMetrics cAdvisor metrics
    pod_cpu: dict[tuple[str, str], float] = {}
    pod_mem: dict[tuple[str, str], int] = {}
    for row in vm_instant('sum by (namespace, pod) (rate(container_cpu_usage_seconds_total{job="k3s-cadvisor",container!="",image!=""}[5m]))'):
        m = row.get("metric", {})
        if m.get("namespace") and m.get("pod"):
            pod_cpu[(m["namespace"], m["pod"])] = round(float(row["value"][1]), 4)
    for row in vm_instant('sum by (namespace, pod) (container_memory_working_set_bytes{job="k3s-cadvisor",container!="",image!=""})'):
        m = row.get("metric", {})
        if m.get("namespace") and m.get("pod"):
            pod_mem[(m["namespace"], m["pod"])] = int(float(row["value"][1]))

    deployments = []
    st_dep, dep_doc = K3S.request("/apis/apps/v1/deployments")
    if st_dep == 200 and isinstance(dep_doc, dict):
        for item in dep_doc.get("items", []):
            meta = item.get("metadata", {})
            spec = item.get("spec", {})
            status = item.get("status", {})
            tpl_spec = spec.get("template", {}).get("spec", {})
            images = [c.get("image", "") for c in tpl_spec.get("containers", [])]
            deployments.append(
                {
                    "namespace": meta.get("namespace", ""),
                    "name": meta.get("name", ""),
                    "kind": "deployment",
                    "desired": spec.get("replicas", 0),
                    "ready": status.get("readyReplicas", 0),
                    "available": status.get("availableReplicas", 0),
                    "unavailable": status.get("unavailableReplicas", 0),
                    "priority_class": tpl_spec.get("priorityClassName", ""),
                    "images": images,
                    "created_at": meta.get("creationTimestamp", ""),
                }
            )

    pods = []
    st_pod, pod_doc = K3S.request("/api/v1/pods")
    if st_pod == 200 and isinstance(pod_doc, dict):
        for item in pod_doc.get("items", []):
            meta = item.get("metadata", {})
            spec = item.get("spec", {})
            status = item.get("status", {})
            ns = meta.get("namespace", "")
            pname = meta.get("name", "")
            c_statuses = {cs.get("name"): cs for cs in status.get("containerStatuses", [])}
            containers = []
            total_restarts = 0
            ready_count = 0
            waiting_reason = ""
            for c in spec.get("containers", []):
                cname = c.get("name", "")
                cs = c_statuses.get(cname, {})
                restarts = cs.get("restartCount", 0)
                total_restarts += restarts
                if cs.get("ready"):
                    ready_count += 1
                state_obj = cs.get("state", {})
                state_name = next(iter(state_obj.keys()), "unknown")
                reason = state_obj.get(state_name, {}).get("reason", "")
                if state_name == "waiting" and reason:
                    waiting_reason = reason
                res = c.get("resources", {})
                containers.append(
                    {
                        "name": cname,
                        "image": c.get("image", ""),
                        "ready": bool(cs.get("ready", False)),
                        "restarts": restarts,
                        "state": state_name,
                        "reason": reason,
                        "requests": res.get("requests", {}),
                        "limits": res.get("limits", {}),
                    }
                )
            pods.append(
                {
                    "namespace": ns,
                    "name": pname,
                    "phase": waiting_reason or status.get("phase", "Unknown"),
                    "ready": f"{ready_count}/{len(containers)}",
                    "all_ready": len(containers) > 0 and ready_count == len(containers),
                    "restarts": total_restarts,
                    "pod_ip": status.get("podIP", ""),
                    "host_network": bool(spec.get("hostNetwork", False)),
                    "priority_class": spec.get("priorityClassName", ""),
                    "created_at": meta.get("creationTimestamp", ""),
                    "cpu_cores": pod_cpu.get((ns, pname)),
                    "memory_bytes": pod_mem.get((ns, pname)),
                    "containers": containers,
                }
            )

    events = []
    st_ev, ev_doc = K3S.request("/api/v1/events?limit=150")
    if st_ev == 200 and isinstance(ev_doc, dict):
        for item in ev_doc.get("items", []):
            inv = item.get("involvedObject", {})
            ts = item.get("lastTimestamp") or item.get("eventTime") or item.get("metadata", {}).get("creationTimestamp", "")
            events.append(
                {
                    "namespace": item.get("metadata", {}).get("namespace", ""),
                    "type": item.get("type", "Normal"),
                    "reason": item.get("reason", ""),
                    "object": f"{inv.get('kind', '')}/{inv.get('name', '')}",
                    "message": item.get("message", ""),
                    "count": item.get("count", 1),
                    "timestamp": ts,
                }
            )
        events.sort(key=lambda e: e["timestamp"], reverse=True)

    return {
        "available": True,
        "namespaces": sorted(namespaces),
        "deployments": sorted(deployments, key=lambda d: (d["namespace"], d["name"])),
        "pods": sorted(pods, key=lambda p: (p["namespace"], p["name"])),
        "events": events[:100],
    }


# ---- Host Services (PostgreSQL 18, Samba, Systemd, Nginx) ------------------


def get_postgres_data() -> dict[str, Any]:
    rc, _, _ = run_cmd(["pg_isready", "-h", "127.0.0.1", "-p", str(CONFIG["pg_port"])], timeout=5)
    if rc != 0:
        return {"up": False, "databases": []}

    def psql_json(sql: str) -> Any:
        rc_q, out_q, _ = run_cmd(
            ["runuser", "-u", "postgres", "--", "psql", "-At", "-c", sql],
            timeout=10,
        )
        if rc_q == 0 and out_q.strip():
            try:
                return json.loads(out_q.strip())
            except Exception:
                return None
        return None

    summary = psql_json(
        """
        SELECT json_build_object(
          'version', current_setting('server_version'),
          'max_connections', current_setting('max_connections')::int,
          'active', (SELECT count(*) FROM pg_stat_activity WHERE state = 'active'),
          'idle', (SELECT count(*) FROM pg_stat_activity WHERE state = 'idle'),
          'idle_in_tx', (SELECT count(*) FROM pg_stat_activity WHERE state = 'idle in transaction'),
          'total_connections', (SELECT count(*) FROM pg_stat_activity)
        );
        """
    ) or {}

    dbs = psql_json(
        """
        SELECT COALESCE(json_agg(row_to_json(t)), '[]'::json) FROM (
          SELECT
            d.datname AS name,
            pg_database_size(d.datname) AS size_bytes,
            s.numbackends AS connections,
            s.xact_commit,
            s.xact_rollback,
            s.deadlocks,
            CASE WHEN (s.blks_hit + s.blks_read) > 0
              THEN round((s.blks_hit::numeric * 100.0) / (s.blks_hit + s.blks_read), 2)
              ELSE NULL END AS cache_hit_pct
          FROM pg_database d
          LEFT JOIN pg_stat_database s ON s.datid = d.oid
          WHERE d.datistemplate = false
          ORDER BY pg_database_size(d.datname) DESC
        ) t;
        """
    ) or []

    return {"up": True, **summary, "databases": dbs}


def get_samba_data() -> dict[str, Any]:
    rc, active_out, _ = run_cmd(["systemctl", "is-active", "samba-smbd.service"], timeout=5)
    active = rc == 0 and active_out.strip() == "active"
    sessions = []
    open_files = 0
    rc_s, out_s, _ = run_cmd(["smbstatus", "--json"], timeout=8)
    if rc_s == 0 and out_s.strip():
        try:
            doc = json.loads(out_s)
            for sid, s in doc.get("sessions", {}).items():
                sessions.append(
                    {
                        "id": sid,
                        "username": s.get("username", ""),
                        "remote_machine": s.get("remote_machine", ""),
                        "protocol": s.get("protocol_version", ""),
                        "encryption": s.get("encryption", {}).get("cipher", ""),
                    }
                )
            open_files = len(doc.get("open_files", {}))
        except Exception:
            pass
    topo = read_json_file(CONFIG["topology_file"]) or {}
    shares = []
    for name, cfg in (topo.get("samba", {}).get("shares") or {}).items():
        shares.append(
            {
                "name": name,
                "path": cfg.get("path", ""),
                "comment": cfg.get("comment", ""),
                "guest_ok": bool(cfg.get("guestOk", False)),
                "read_only": bool(cfg.get("readOnly", False)),
            }
        )
    return {"active": active, "sessions": sessions, "open_files": open_files, "shares": shares}


def get_systemd_units() -> list[dict[str, Any]]:
    units = []
    for unit in TRACKED_UNITS:
        rc, out, _ = run_cmd(
            [
                "systemctl",
                "show",
                unit,
                "--property=LoadState,ActiveState,SubState,MemoryCurrent,CPUUsageNSec,ActiveEnterTimestampUSec,Description",
            ],
            timeout=5,
        )
        if rc != 0:
            continue
        props = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
        if props.get("LoadState") == "not-found":
            continue
        mem_raw = props.get("MemoryCurrent", "")
        cpu_raw = props.get("CPUUsageNSec", "")
        ts_raw = props.get("ActiveEnterTimestampUSec", "")
        units.append(
            {
                "unit": unit,
                "active_state": props.get("ActiveState", "unknown"),
                "sub_state": props.get("SubState", ""),
                "description": props.get("Description", ""),
                "memory_bytes": int(mem_raw) if mem_raw.isdigit() else None,
                "cpu_seconds": round(int(cpu_raw) / 1e9, 2) if cpu_raw.isdigit() else None,
                "active_since": int(ts_raw) // 1_000_000 if ts_raw.isdigit() and int(ts_raw) > 0 else None,
            }
        )
    return units


def get_services_data() -> dict[str, Any]:
    topo = read_json_file(CONFIG["topology_file"]) or {}
    domain = topo.get("tls", {}).get("internalDomain", "local.ahara.io")
    vhosts = [
        {"host": f"{name}.{domain}", "upstream": cfg.get("upstream", ""), "websocket": bool(cfg.get("websocket", False))}
        for name, cfg in sorted((topo.get("tls", {}).get("proxyVhosts") or {}).items())
    ]
    return {
        "systemd": get_systemd_units(),
        "postgres": get_postgres_data(),
        "samba": get_samba_data(),
        "nginx_vhosts": vhosts,
    }


def get_maintenance_data() -> dict[str, Any]:
    pool = CONFIG["pool"]
    timers = []
    for t_tpl, s_tpl, label, can_trigger in MAINTENANCE_TIMERS:
        t_unit = t_tpl.format(pool=pool)
        s_unit = s_tpl.format(pool=pool)
        rc, out, _ = run_cmd(
            ["systemctl", "show", t_unit, "--property=LoadState,ActiveState,LastTriggerUSec,NextElapseUSecRealtime"],
            timeout=5,
        )
        t_props = dict(line.split("=", 1) for line in out.splitlines() if "=" in line) if rc == 0 else {}
        rc2, out2, _ = run_cmd(
            ["systemctl", "show", s_unit, "--property=ActiveState,Result,ExecMainStatus,ExecMainExitTimestampUSec"],
            timeout=5,
        )
        s_props = dict(line.split("=", 1) for line in out2.splitlines() if "=" in line) if rc2 == 0 else {}

        def usec_to_sec(val: str) -> int | None:
            return int(val) // 1_000_000 if val.isdigit() and int(val) > 0 else None

        timers.append(
            {
                "label": label,
                "timer": t_unit,
                "service": s_unit,
                "can_trigger": can_trigger,
                "timer_state": t_props.get("ActiveState", "unknown"),
                "service_state": s_props.get("ActiveState", "unknown"),
                "last_result": s_props.get("Result", "unknown"),
                "last_exit_code": int(s_props["ExecMainStatus"]) if s_props.get("ExecMainStatus", "").isdigit() else None,
                "last_run": usec_to_sec(t_props.get("LastTriggerUSec", "")),
                "next_run": usec_to_sec(t_props.get("NextElapseUSecRealtime", "")),
            }
        )
    return {
        "timers": timers,
        "last_backup": read_json_file(CONFIG["backup_state"]),
        "last_update": read_json_file(CONFIG["update_state"]),
    }


def _iso_to_epoch(val: str | None) -> int | None:
    if not val:
        return None
    try:
        dt = datetime.datetime.fromisoformat(val.replace("Z", "+00:00"))
        return int(dt.timestamp())
    except Exception:
        return None


def get_backups_data() -> dict[str, Any]:
    targets: list[dict[str, Any]] = []
    backup_dir = CONFIG["backup_dir"]

    def usec_to_sec(val: str) -> int | None:
        return int(val) // 1_000_000 if val.isdigit() and int(val) > 0 else None

    # 1. NAS-managed restic targets
    for tid, label, cadence, retention in RESTIC_TARGETS:
        t_unit = f"nas-backup-{tid}.timer"
        s_unit = f"nas-backup-{tid}.service"
        rc_t, out_t, _ = run_cmd(
            ["systemctl", "show", t_unit, "--property=ActiveState,LastTriggerUSec,NextElapseUSecRealtime"],
            timeout=5,
        )
        t_props = dict(line.split("=", 1) for line in out_t.splitlines() if "=" in line) if rc_t == 0 else {}
        rc_s, out_s, _ = run_cmd(
            ["systemctl", "show", s_unit, "--property=ActiveState,Result,ExecMainStatus"],
            timeout=5,
        )
        s_props = dict(line.split("=", 1) for line in out_s.splitlines() if "=" in line) if rc_s == 0 else {}
        state = read_json_file(os.path.join(backup_dir, f"{tid}.json")) or {}

        running = s_props.get("ActiveState") in ("activating", "active")
        if running:
            status = "running"
        elif state:
            status = "ok" if state.get("exit_code") == 0 else "error"
        elif s_props.get("Result") == "success":
            status = "ok"
        elif s_props.get("Result") in ("exit-code", "timeout", "failed"):
            status = "error"
        else:
            status = "never"

        targets.append(
            {
                "id": tid,
                "label": label,
                "group": "nas-restic",
                "engine": "restic",
                "cadence": cadence,
                "retention": retention,
                "status": status,
                "last_run": state.get("timestamp") or usec_to_sec(t_props.get("LastTriggerUSec", "")),
                "last_success": state.get("last_success_timestamp") or (state.get("timestamp") if status == "ok" else None),
                "next_run": usec_to_sec(t_props.get("NextElapseUSecRealtime", "")),
                "duration_seconds": state.get("duration_seconds"),
                "total_bytes": state.get("total_bytes"),
                "data_added_bytes": state.get("data_added_bytes"),
                "snapshot_count": state.get("snapshot_count"),
                "can_run": True,
                "can_verify": False,
                "detail": state.get("message") or ("Running…" if running else "Awaiting first scheduled run"),
            }
        )

    # 2. Sulion self-managed archive (durable PG dump + idle transcripts -> S3 Glacier IR)
    st_sul, sul = http_json(f"{CONFIG['sulion_url']}/api/admin/archive", timeout=4)
    if st_sul == 200 and isinstance(sul, dict):
        last_cycle = _iso_to_epoch(sul.get("last_cycle_completed_at") or sul.get("last_dump_at"))
        archived = sul.get("archived_sessions")
        purged = sul.get("purged_sessions")
        bucket = sul.get("store") or sul.get("bucket") or "sulion-archive"
        detail_parts = [str(bucket)]
        if archived is not None:
            detail_parts.append(f"{archived} archived")
        if purged is not None:
            detail_parts.append(f"{purged} purged")
        targets.append(
            {
                "id": "sulion",
                "label": "Sulion Transcripts & Durable PG Dump",
                "group": "self-managed",
                "engine": "sulion-archive",
                "cadence": "Every 14d",
                "retention": "Glacier IR (30d), permanent",
                "status": "ok" if last_cycle else "never",
                "last_run": last_cycle,
                "last_success": last_cycle,
                "next_run": None,
                "duration_seconds": None,
                "total_bytes": None,
                "data_added_bytes": None,
                "snapshot_count": archived if isinstance(archived, int) else None,
                "can_run": True,
                "can_verify": True,
                "detail": " · ".join(detail_parts),
            }
        )
    else:
        targets.append(
            {
                "id": "sulion",
                "label": "Sulion Transcripts & Durable PG Dump",
                "group": "self-managed",
                "engine": "sulion-archive",
                "cadence": "Every 14d",
                "retention": "Glacier IR (30d), permanent",
                "status": "unknown",
                "last_run": None,
                "last_success": None,
                "next_run": None,
                "duration_seconds": None,
                "total_bytes": None,
                "data_added_bytes": None,
                "snapshot_count": None,
                "can_run": True,
                "can_verify": True,
                "detail": "Sulion API unreachable",
            }
        )

    # 3. ahara-trust secret store S3 backup (from VictoriaMetrics node_exporter textfile)
    trust_ts = vm_scalar("trust_secret_backup_last_run_timestamp_seconds")
    trust_rc = vm_scalar("trust_secret_backup_last_exit_code")
    if trust_rc is not None:
        trust_status = "ok" if int(trust_rc) == 0 else "error"
        trust_detail = "SSE-KMS S3 on change + daily (includes restic password & SSH keys)"
    else:
        trust_status = "unknown"
        trust_detail = "Awaiting trust-secret-backup metrics from ahara-trust"
    targets.append(
        {
            "id": "trust-secrets",
            "label": "Ahara Trust Secret Store & Keys",
            "group": "self-managed",
            "engine": "trust-secret-backup",
            "cadence": "On change + daily",
            "retention": "S3 versioned (SSE-KMS)",
            "status": trust_status,
            "last_run": int(trust_ts) if trust_ts and trust_ts > 0 else None,
            "last_success": int(trust_ts) if trust_ts and trust_ts > 0 and trust_status == "ok" else None,
            "next_run": None,
            "duration_seconds": None,
            "total_bytes": None,
            "data_added_bytes": None,
            "snapshot_count": None,
            "can_run": False,
            "can_verify": False,
            "detail": trust_detail,
        }
    )

    # 4. house-sensors raw archive (from VictoriaMetrics / K3s)
    hs_ready = vm_scalar('kube_deployment_status_replicas_ready{namespace="house-sensors",deployment="raw-archive-cleanup"}')
    hs_ok = vm_scalar('sum(increase(house_sensors_raw_archive_cycles_total{outcome="success"}[24h]))')
    hs_err = vm_scalar('sum(increase(house_sensors_raw_archive_cycles_total{outcome="error"}[24h]))')
    hs_chunks = vm_scalar('sum(increase(house_sensors_raw_archive_chunks_total[24h]))')
    if hs_ready is not None and hs_ready >= 1:
        hs_status = "error" if (hs_err and hs_err > 0) else "ok"
        hs_detail = f"K3s pod ready · 24h cycles ok={int(hs_ok or 0)} err={int(hs_err or 0)} · chunks={int(hs_chunks or 0)} (delete paused)"
    else:
        hs_status = "unknown"
        hs_detail = "K3s deployment house-sensors/raw-archive-cleanup not reporting"
    targets.append(
        {
            "id": "house-sensors-raw",
            "label": "House Sensors Raw InfluxDB Archive",
            "group": "self-managed",
            "engine": "house-sensors-archive",
            "cadence": "Hourly loop",
            "retention": "S3 gzipped line protocol",
            "status": hs_status,
            "last_run": None,
            "last_success": None,
            "next_run": None,
            "duration_seconds": None,
            "total_bytes": None,
            "data_added_bytes": None,
            "snapshot_count": int(hs_chunks) if hs_chunks is not None else None,
            "can_run": False,
            "can_verify": False,
            "detail": hs_detail,
        }
    )

    return {
        "bandwidth_cap_mbps": 10,
        "repository": CONFIG["backup_repo"],
        "targets": targets,
    }


def get_network_data() -> dict[str, Any]:
    wg_up = vm_scalar("max(wg_interface_up)")
    wg_handshake = vm_scalar("time() - max(wg_peer_latest_handshake_seconds)")
    wg_vol_24h = vm_scalar("sum(increase(wg_peer_rx_bytes_total[24h])) + sum(increase(wg_peer_tx_bytes_total[24h]))")

    suri_up = vm_scalar("max(suricata_up)")
    suri_rules = vm_scalar("max(suricata_rules_loaded)")
    suri_alerts_24h = vm_scalar("sum(increase(suricata_signature_alerts_total[24h]))")
    suri_blocked = vm_scalar("max(suricata_blocked_packets_total)")
    suri_pps = vm_scalar("sum(rate(suricata_queued_packets_total[5m]))")

    flows = []
    for row in vm_instant("sort_desc(sum by (flow) (increase(gateway_flow_bytes_total[24h])))"):
        flow = row.get("metric", {}).get("flow", "")
        val = float(row["value"][1])
        if flow:
            flows.append({"flow": flow, "bytes_24h": int(val)})

    top_sigs = []
    for row in vm_instant("sort_desc(sum by (signature, severity, dest) (increase(suricata_signature_alerts_total[24h])) > 0)"):
        m = row.get("metric", {})
        top_sigs.append(
            {
                "signature": m.get("signature", ""),
                "severity": m.get("severity", ""),
                "dest": m.get("dest", ""),
                "count_24h": int(round(float(row["value"][1]))),
            }
        )

    top_dests = []
    for row in vm_instant("sort_desc(sum by (dest) (increase(suricata_signature_alerts_total[24h])) > 0)"):
        dest = row.get("metric", {}).get("dest", "")
        if dest:
            top_dests.append({"dest": dest, "count_24h": int(round(float(row["value"][1])))})

    edge_map: dict[str, dict[str, Any]] = {}
    for row in vm_instant('up{job="host-metrics"}'):
        inst = row.get("metric", {}).get("instance", "")
        if inst:
            edge_map[inst] = {"instance": inst, "up": float(row["value"][1]) == 1.0, "cpu_pct": None, "mem_pct": None, "disk_pct": None, "load1": None}
    for row in vm_instant('100 - (avg by (instance) (rate(node_cpu_seconds_total{job="host-metrics",mode="idle"}[5m])) * 100)'):
        inst = row.get("metric", {}).get("instance", "")
        if inst in edge_map:
            edge_map[inst]["cpu_pct"] = round(float(row["value"][1]), 1)
    for row in vm_instant('100 * (1 - (node_memory_MemAvailable_bytes{job="host-metrics"} / node_memory_MemTotal_bytes{job="host-metrics"}))'):
        inst = row.get("metric", {}).get("instance", "")
        if inst in edge_map:
            edge_map[inst]["mem_pct"] = round(float(row["value"][1]), 1)
    for row in vm_instant('100 * (1 - (node_filesystem_avail_bytes{job="host-metrics",fstype!~"tmpfs|overlay",mountpoint="/"} / node_filesystem_size_bytes{job="host-metrics",fstype!~"tmpfs|overlay",mountpoint="/"}))'):
        inst = row.get("metric", {}).get("instance", "")
        if inst in edge_map:
            edge_map[inst]["disk_pct"] = round(float(row["value"][1]), 1)
    for row in vm_instant('node_load1{job="host-metrics"}'):
        inst = row.get("metric", {}).get("instance", "")
        if inst in edge_map:
            edge_map[inst]["load1"] = round(float(row["value"][1]), 2)

    return {
        "wireguard": {
            "up": wg_up == 1.0 if wg_up is not None else None,
            "handshake_age_seconds": int(wg_handshake) if wg_handshake is not None and wg_handshake >= 0 else None,
            "volume_24h_bytes": int(wg_vol_24h) if wg_vol_24h is not None else None,
        },
        "suricata": {
            "up": suri_up == 1.0 if suri_up is not None else None,
            "rules_loaded": int(suri_rules) if suri_rules is not None else None,
            "alerts_24h": int(round(suri_alerts_24h)) if suri_alerts_24h is not None else None,
            "blocked_packets": int(suri_blocked) if suri_blocked is not None else None,
            "inspected_pps": round(suri_pps, 1) if suri_pps is not None else None,
            "top_signatures": top_sigs[:25],
            "top_destinations": top_dests[:15],
        },
        "flows_24h": flows[:25],
        "edge_hosts": sorted(edge_map.values(), key=lambda x: x["instance"]),
    }


def get_logs_labels() -> dict[str, Any]:
    loki = CONFIG["loki_url"]
    out: dict[str, list[str]] = {}
    ok = False
    for label in ("unit", "host", "job", "level", "service_name", "source"):
        st, doc = http_json(f"{loki}/loki/api/v1/label/{label}/values", timeout=5)
        if st == 200 and isinstance(doc, dict) and doc.get("status") == "success":
            ok = True
            vals = doc.get("data") or []
            out[label] = sorted(str(v) for v in vals if v)
        else:
            out[label] = []
    return {"available": ok, "labels": out}


def query_loki_logs(
    query: str,
    start_ns: int,
    end_ns: int,
    limit: int = 200,
    direction: str = "backward",
) -> tuple[int, dict[str, Any]]:
    q = query.strip()
    if not q or len(q) > 2000:
        return 400, {"error": "query must be 1..2000 characters"}
    limit = max(1, min(500, limit))
    direction = "forward" if direction == "forward" else "backward"
    params = urllib.parse.urlencode(
        {
            "query": q,
            "start": str(start_ns),
            "end": str(end_ns),
            "limit": str(limit),
            "direction": direction,
        }
    )
    st, doc = http_json(f"{CONFIG['loki_url']}/loki/api/v1/query_range?{params}", timeout=12)
    if st != 200 or not isinstance(doc, dict):
        return st, {"error": (doc or {}).get("error", "Loki query failed") if isinstance(doc, dict) else str(doc), "entries": []}
    entries: list[dict[str, Any]] = []
    for stream_obj in doc.get("data", {}).get("result", []):
        labels = stream_obj.get("stream") or {}
        for item in stream_obj.get("values") or []:
            if len(item) >= 2:
                ts_ns = str(item[0])
                try:
                    ts_ms = int(ts_ns) // 1_000_000
                except Exception:
                    ts_ms = 0
                entries.append({"ts_ns": ts_ns, "ts_ms": ts_ms, "line": str(item[1]), "labels": labels})
    entries.sort(key=lambda e: e["ts_ns"], reverse=(direction == "backward"))
    return 200, {"query": q, "count": len(entries), "entries": entries[:limit]}


def get_alerts_data() -> dict[str, Any]:
    st_a, alerts = http_json(f"{CONFIG['alertmanager_url']}/api/v2/alerts?silenced=true&inhibited=true&active=true")
    st_s, silences = http_json(f"{CONFIG['alertmanager_url']}/api/v2/silences")
    st_r, rules_doc = http_json(f"{CONFIG['vmalert_url']}/api/v1/rules")
    return {
        "alertmanager_up": st_a == 200,
        "alerts": alerts if st_a == 200 and isinstance(alerts, list) else [],
        "silences": [s for s in (silences if st_s == 200 and isinstance(silences, list) else []) if s.get("status", {}).get("state") == "active"],
        "rule_groups": (rules_doc or {}).get("data", {}).get("groups", []) if st_r == 200 and isinstance(rules_doc, dict) else [],
    }


def get_host_vitals() -> dict[str, Any]:
    uptime = 0.0
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as fh:
            uptime = float(fh.read().split()[0])
    except Exception:
        pass

    loadavg = [0.0, 0.0, 0.0]
    try:
        loadavg = [round(x, 2) for x in os.getloadavg()]
    except Exception:
        pass

    meminfo: dict[str, int] = {}
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            for line in fh:
                if ":" in line:
                    k, v = line.split(":", 1)
                    parts = v.strip().split()
                    if parts and parts[0].isdigit():
                        meminfo[k] = int(parts[0]) * 1024
    except Exception:
        pass

    root_stat = os.statvfs("/")
    root_total = root_stat.f_blocks * root_stat.f_frsize
    root_avail = root_stat.f_bavail * root_stat.f_frsize
    root_used = root_total - (root_stat.f_bfree * root_stat.f_frsize)

    return {
        "hostname": socket.gethostname(),
        "uptime_seconds": int(uptime),
        "loadavg": loadavg,
        "cpu_cores": os.cpu_count() or 0,
        "memory": {
            "total_bytes": meminfo.get("MemTotal", 0),
            "available_bytes": meminfo.get("MemAvailable", 0),
            "used_bytes": max(0, meminfo.get("MemTotal", 0) - meminfo.get("MemAvailable", 0)),
            "arc_bytes": read_zfs_arc().get("size_bytes") or 0,
        },
        "boot_disk": {
            "total_bytes": root_total,
            "used_bytes": root_used,
            "avail_bytes": root_avail,
            "used_pct": round((root_used / root_total) * 100.0, 1) if root_total > 0 else 0.0,
        },
    }


def get_overview_data() -> dict[str, Any]:
    vitals = get_host_vitals()
    zfs = get_zfs_data()
    k3s = get_k3s_data()
    alerts_data = get_alerts_data()
    firing = [a for a in alerts_data["alerts"] if a.get("status", {}).get("state") == "active"]

    # Fleet reachability & cert expiry from local bare-metal VictoriaMetrics
    fleet = []
    for row in vm_instant('up{job=~"node-exporter|gateway|trust|collector|devbox"}'):
        m = row.get("metric", {})
        host = m.get("host") or m.get("job") or "unknown"
        fleet.append({"host": host, "job": m.get("job", ""), "instance": m.get("instance", ""), "up": float(row["value"][1]) == 1.0})
    fleet.sort(key=lambda x: x["host"])

    certs = []
    now = time.time()
    for row in vm_instant("nas_cert_expiry_timestamp_seconds"):
        m = row.get("metric", {})
        exp = float(row["value"][1])
        certs.append(
            {
                "host": m.get("host", "nas"),
                "name": m.get("name", "unknown"),
                "expires_at": int(exp),
                "days_remaining": round((exp - now) / 86400.0, 1),
            }
        )
    certs.sort(key=lambda c: c["days_remaining"])

    # Workload-segmented memory breakdown (bytes)
    workload_mem = []
    arc = vitals["memory"]["arc_bytes"]
    if arc > 0:
        workload_mem.append({"group": "zfs", "name": "ZFS ARC", "bytes": arc})
    for row in vm_instant('nas_service_memory_current_bytes{unit!="k3s.service"}'):
        val = int(float(row["value"][1]))
        if val > 0:
            workload_mem.append({"group": "native", "name": row["metric"].get("unit", ""), "bytes": val})
    for row in vm_instant('sum by (namespace) (container_memory_working_set_bytes{job="k3s-cadvisor",container!="",image!=""})'):
        val = int(float(row["value"][1]))
        if val > 0:
            workload_mem.append({"group": "k3s", "name": f"k3s/{row['metric'].get('namespace', '')}", "bytes": val})
    workload_mem.sort(key=lambda x: x["bytes"], reverse=True)

    power_watts = vm_scalar('sum(ipmi_power_watts) or sum(rate(node_rapl_package_joules_total{job="node-exporter"}[2m]))')
    max_drive_temp = vm_scalar('max(smartctl_device_temperature{temperature_type="current"})')
    cpu_pct = vm_scalar('100 * (1 - avg(rate(node_cpu_seconds_total{job="node-exporter",mode="idle"}[2m])))')

    k3s_pods = k3s.get("pods", [])
    k3s_summary = {
        "available": k3s.get("available", False),
        "total_pods": len(k3s_pods),
        "ready_pods": sum(1 for p in k3s_pods if p.get("all_ready")),
        "problem_pods": sum(1 for p in k3s_pods if not p.get("all_ready") and p.get("phase") != "Succeeded"),
        "total_restarts": sum(p.get("restarts", 0) for p in k3s_pods),
        "deployments": len(k3s.get("deployments", [])),
    }

    return {
        "timestamp": int(now),
        "vitals": {**vitals, "cpu_pct": round(cpu_pct, 1) if cpu_pct is not None else None},
        "power_watts": round(power_watts, 1) if power_watts is not None else None,
        "max_drive_temp_c": round(max_drive_temp, 1) if max_drive_temp is not None else None,
        "zfs_pools": zfs["pools"],
        "zfs_arc": zfs["arc"],
        "k3s": k3s_summary,
        "workload_memory": workload_mem[:16],
        "fleet": fleet,
        "certs": certs,
        "alerts_firing": len(firing),
        "alerts_top": firing[:10],
        "last_backup": read_json_file(CONFIG["backup_state"]),
        "last_update": read_json_file(CONFIG["update_state"]),
    }


# ---- HTTP Server -----------------------------------------------------------


class ConsoleApiHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        print(f"nas-console-api: {fmt % args}", flush=True)

    def _actor(self) -> str:
        return (self.headers.get("x-actor") or "unknown").strip()

    def _send_json(self, status: int, body: Any) -> None:
        raw = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        if length > 256 * 1024:
            raise ValueError("request body too large")
        raw = self.rfile.read(length)
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("JSON body must be an object")
        return parsed

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/api/health":
            self._send_json(200, {"ok": True, "host": socket.gethostname()})
        elif path == "/api/overview":
            self._send_json(200, get_overview_data())
        elif path == "/api/zfs":
            self._send_json(200, get_zfs_data())
        elif path == "/api/disks":
            self._send_json(200, get_disks_data())
        elif path == "/api/hardware":
            self._send_json(200, get_hardware_data())
        elif path == "/api/k3s":
            self._send_json(200, get_k3s_data())
        elif path == "/api/k3s/logs":
            ns = (qs.get("namespace") or [""])[0]
            pod = (qs.get("pod") or [""])[0]
            container = (qs.get("container") or [""])[0]
            previous = (qs.get("previous") or ["false"])[0].lower() == "true"
            try:
                tail = max(1, min(2000, int((qs.get("tail") or ["200"])[0])))
            except ValueError:
                tail = 200
            if not SAFE_K8S_NAME_RE.match(ns) or not SAFE_K8S_NAME_RE.match(pod):
                self._send_json(400, {"error": "invalid namespace or pod name"})
                return
            params: dict[str, str] = {"tailLines": str(tail), "timestamps": "true"}
            if container:
                if not SAFE_K8S_NAME_RE.match(container):
                    self._send_json(400, {"error": "invalid container name"})
                    return
                params["container"] = container
            if previous:
                params["previous"] = "true"
            st, text = K3S.request(
                f"/api/v1/namespaces/{ns}/pods/{pod}/log?{urllib.parse.urlencode(params)}",
                raw_text=True,
                timeout=15,
            )
            self._send_json(st, {"namespace": ns, "pod": pod, "container": container, "previous": previous, "logs": text})
        elif path == "/api/services":
            self._send_json(200, get_services_data())
        elif path == "/api/maintenance":
            self._send_json(200, get_maintenance_data())
        elif path == "/api/backups":
            self._send_json(200, get_backups_data())
        elif path == "/api/network":
            self._send_json(200, get_network_data())
        elif path == "/api/logs/labels":
            self._send_json(200, get_logs_labels())
        elif path == "/api/logs/query":
            q = (qs.get("query") or ['{host="ahara-nas"}'])[0]
            now_ns = int(time.time() * 1e9)
            try:
                start_sec = int((qs.get("start") or [str(int(time.time()) - 3600)])[0])
                end_sec = int((qs.get("end") or [str(int(time.time()))])[0])
                start_ns = start_sec * 1_000_000_000 if start_sec < 10**12 else start_sec
                end_ns = end_sec * 1_000_000_000 if end_sec < 10**12 else end_sec
            except ValueError:
                start_ns = now_ns - 3600 * 1_000_000_000
                end_ns = now_ns
            try:
                limit = int((qs.get("limit") or ["200"])[0])
            except ValueError:
                limit = 200
            direction = (qs.get("direction") or ["backward"])[0]
            st, data = query_loki_logs(q, start_ns, end_ns, limit=limit, direction=direction)
            self._send_json(st, data)
        elif path == "/api/alerts":
            self._send_json(200, get_alerts_data())
        elif path == "/api/audit":
            self._send_json(200, read_audit())
        elif path in ("/api/metrics/query", "/api/metrics/query_range"):
            vm_endpoint = "/api/v1/query" if path.endswith("/query") else "/api/v1/query_range"
            st, data = http_json(f"{CONFIG['vm_url']}{vm_endpoint}?{parsed.query}", timeout=10)
            self._send_json(st, data)
        else:
            self._send_json(404, {"error": f"unknown endpoint: {path}"})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        actor = self._actor()
        try:
            body = self._read_json_body()
        except Exception as exc:
            self._send_json(400, {"error": str(exc)})
            return

        if path == "/api/zfs/scrub":
            pool = body.get("pool") or CONFIG["pool"]
            stop = bool(body.get("stop", False))
            if pool != CONFIG["pool"]:
                self._send_json(400, {"error": f"pool must be '{CONFIG['pool']}'"})
                return
            cmd = ["zpool", "scrub", "-s", pool] if stop else ["zpool", "scrub", pool]
            rc, out, err = run_cmd(cmd, timeout=20)
            action = "zfs.scrub.stop" if stop else "zfs.scrub.start"
            append_audit(actor, action, pool, "ok" if rc == 0 else "error", err.strip() or out.strip())
            self._send_json(200 if rc == 0 else 500, {"ok": rc == 0, "message": err.strip() or out.strip() or "Scrub updated"})

        elif path == "/api/zfs/snapshot":
            dataset = str(body.get("dataset") or "")
            name = str(body.get("name") or "").strip()
            pool = CONFIG["pool"]
            if not (dataset == pool or dataset.startswith(f"{pool}/")) or ".." in dataset or "@" in dataset:
                self._send_json(400, {"error": "invalid dataset"})
                return
            if not SAFE_SNAP_NAME_RE.match(name):
                self._send_json(400, {"error": "invalid snapshot name (alphanumeric, dot, dash, underscore)"})
                return
            snap = f"{dataset}@{name}"
            rc, out, err = run_cmd(["zfs", "snapshot", snap], timeout=20)
            append_audit(actor, "zfs.snapshot.create", snap, "ok" if rc == 0 else "error", err.strip())
            self._send_json(200 if rc == 0 else 500, {"ok": rc == 0, "snapshot": snap, "error": err.strip() if rc != 0 else None})

        elif path == "/api/zfs/snapshot/delete":
            snap = str(body.get("snapshot") or "").strip()
            pool = CONFIG["pool"]
            if "@" not in snap:
                self._send_json(400, {"error": "snapshot must contain @"})
                return
            ds, short = snap.split("@", 1)
            if not (ds == pool or ds.startswith(f"{pool}/")) or not SAFE_SNAP_NAME_RE.match(short):
                self._send_json(400, {"error": "invalid snapshot target"})
                return
            rc, out, err = run_cmd(["zfs", "destroy", snap], timeout=20)
            append_audit(actor, "zfs.snapshot.delete", snap, "ok" if rc == 0 else "error", err.strip())
            self._send_json(200 if rc == 0 else 500, {"ok": rc == 0, "snapshot": snap, "error": err.strip() if rc != 0 else None})

        elif path == "/api/disks/selftest":
            dev = str(body.get("device") or "")
            mode = str(body.get("mode") or "short")
            if mode not in ("short", "long"):
                self._send_json(400, {"error": "mode must be 'short' or 'long'"})
                return
            if not SAFE_DEVICE_RE.match(dev) or dev not in scan_smart_devices():
                self._send_json(400, {"error": f"device {dev} is not a recognized block drive"})
                return
            rc, out, err = run_cmd(["smartctl", "-t", mode, dev], timeout=15)
            append_audit(actor, f"smart.selftest.{mode}", dev, "ok" if rc == 0 else "error", out.strip() or err.strip())
            self._send_json(200 if rc == 0 else 500, {"ok": rc == 0, "message": out.strip() or err.strip()})

        elif path == "/api/k3s/restart":
            ns = str(body.get("namespace") or "")
            kind = str(body.get("kind") or "deployment")
            name = str(body.get("name") or "")
            if kind not in ("deployment", "statefulset", "daemonset"):
                self._send_json(400, {"error": "kind must be deployment, statefulset, or daemonset"})
                return
            if not SAFE_K8S_NAME_RE.match(ns) or not SAFE_K8S_NAME_RE.match(name):
                self._send_json(400, {"error": "invalid namespace or resource name"})
                return
            plural = f"{kind}s"
            patch = {
                "spec": {
                    "template": {
                        "metadata": {
                            "annotations": {
                                "kubectl.kubernetes.io/restartedAt": datetime.datetime.now(datetime.timezone.utc).isoformat()
                            }
                        }
                    }
                }
            }
            st, res = K3S.request(
                f"/apis/apps/v1/namespaces/{ns}/{plural}/{name}",
                method="PATCH",
                body=patch,
                content_type="application/strategic-merge-patch+json",
            )
            ok = 200 <= st < 300
            append_audit(actor, f"k3s.{kind}.restart", f"{ns}/{name}", "ok" if ok else "error", "" if ok else str(res))
            self._send_json(200 if ok else st, {"ok": ok, "target": f"{ns}/{name}", "error": None if ok else res})

        elif path == "/api/maintenance/run":
            unit = str(body.get("unit") or "")
            pool = CONFIG["pool"]
            allowed = {s_tpl.format(pool=pool) for _, s_tpl, _, can in MAINTENANCE_TIMERS if can}
            if unit not in allowed:
                self._send_json(400, {"error": f"unit '{unit}' is not triggerable"})
                return
            rc, out, err = run_cmd(["systemctl", "start", "--no-block", unit], timeout=10)
            append_audit(actor, "maintenance.run", unit, "ok" if rc == 0 else "error", err.strip())
            self._send_json(200 if rc == 0 else 500, {"ok": rc == 0, "unit": unit, "error": err.strip() if rc != 0 else None})

        elif path == "/api/backups/run":
            target = str(body.get("target") or "").strip()
            restic_ids = {t[0] for t in RESTIC_TARGETS}
            if target in restic_ids:
                unit = f"nas-backup-{target}.service"
                rc, out, err = run_cmd(["systemctl", "start", "--no-block", unit], timeout=10)
                append_audit(actor, "backup.run", target, "ok" if rc == 0 else "error", err.strip())
                self._send_json(200 if rc == 0 else 500, {"ok": rc == 0, "target": target, "unit": unit, "error": err.strip() if rc != 0 else None})
            elif target == "sulion":
                st, res = http_json(f"{CONFIG['sulion_url']}/api/admin/archive/run", method="POST", payload={}, timeout=10)
                ok = 200 <= st < 300
                append_audit(actor, "backup.run", "sulion", "ok" if ok else "error", "" if ok else str(res))
                self._send_json(200 if ok else st, {"ok": ok, "target": "sulion", "result": res})
            else:
                self._send_json(400, {"error": f"backup target '{target}' is not triggerable"})

        elif path == "/api/backups/verify":
            target = str(body.get("target") or "").strip()
            deep = bool(body.get("deep", False))
            if target == "sulion":
                st, res = http_json(f"{CONFIG['sulion_url']}/api/admin/archive/verify", method="POST", payload={"deep": deep}, timeout=10)
                ok = 200 <= st < 300
                append_audit(actor, "backup.verify", "sulion", "ok" if ok else "error", f"deep={deep}" if ok else str(res))
                self._send_json(200 if ok else st, {"ok": ok, "target": "sulion", "result": res})
            else:
                self._send_json(400, {"error": f"backup verify not supported for target '{target}'"})

        elif path == "/api/alerts/test":
            now_dt = datetime.datetime.now(datetime.timezone.utc)
            end_dt = now_dt + datetime.timedelta(minutes=2)
            payload = [
                {
                    "labels": {
                        "alertname": "ConsoleTestAlert",
                        "severity": "warning",
                        "component": "test",
                        "host": "nas",
                        "source": "console",
                    },
                    "annotations": {
                        "summary": "Test alert from manage.local.ahara.io",
                        "description": f"Triggered by {actor} to verify bare-metal Alertmanager -> AWS SES email delivery.",
                    },
                    "startsAt": now_dt.isoformat(),
                    "endsAt": end_dt.isoformat(),
                }
            ]
            st, res = http_json(f"{CONFIG['alertmanager_url']}/api/v2/alerts", method="POST", payload=payload)
            ok = 200 <= st < 300
            append_audit(actor, "alert.test", "ConsoleTestAlert", "ok" if ok else "error", "" if ok else str(res))
            self._send_json(
                200 if ok else st,
                {
                    "ok": ok,
                    "message": "Test alert sent to Alertmanager — email will arrive within ~30s." if ok else str(res),
                },
            )

        elif path == "/api/alerts/silence":
            matchers = body.get("matchers")
            duration_min = int(body.get("duration_minutes") or 60)
            comment = str(body.get("comment") or "Silenced from manage.local.ahara.io").strip()
            if not isinstance(matchers, list) or not matchers:
                self._send_json(400, {"error": "matchers must be a non-empty list"})
                return
            duration_min = max(5, min(7 * 24 * 60, duration_min))
            now_dt = datetime.datetime.now(datetime.timezone.utc)
            end_dt = now_dt + datetime.timedelta(minutes=duration_min)
            payload = {
                "matchers": matchers,
                "startsAt": now_dt.isoformat(),
                "endsAt": end_dt.isoformat(),
                "createdBy": actor,
                "comment": comment,
            }
            st, res = http_json(f"{CONFIG['alertmanager_url']}/api/v2/silences", method="POST", payload=payload)
            ok = 200 <= st < 300
            append_audit(actor, "alert.silence", json.dumps(matchers), "ok" if ok else "error", comment)
            self._send_json(st, res)

        elif path == "/api/ipmi/intrusion-reset":
            if not os.path.exists("/dev/ipmi0"):
                self._send_json(503, {"ok": False, "message": "In-band IPMI device /dev/ipmi0 not present"})
                return
            rc, out, err = run_cmd(["ipmitool", "raw", "0x30", "0x03"], timeout=15)
            detail = err.strip() or out.strip() or "Chassis intrusion latch reset"
            append_audit(actor, "ipmi.intrusion.reset", "nas", "ok" if rc == 0 else "error", detail)
            self._send_json(
                200 if rc == 0 else 500,
                {
                    "ok": rc == 0,
                    "message": "Chassis intrusion latch reset (alert clears on next 30s scrape if cover is closed)."
                    if rc == 0
                    else detail,
                },
            )

        elif path == "/api/ipmi/power":
            action = str(body.get("action") or "")
            confirm = str(body.get("confirm") or "")
            if confirm != "CONFIRM-NAS-POWER":
                self._send_json(400, {"error": "explicit confirmation token CONFIRM-NAS-POWER required"})
                return
            if action == "soft-reboot":
                cmd = ["systemctl", "reboot"]
            elif action == "hard-reset":
                cmd = ["ipmitool", "chassis", "power", "reset"]
            elif action == "power-cycle":
                cmd = ["ipmitool", "chassis", "power", "cycle"]
            else:
                self._send_json(400, {"error": "action must be soft-reboot, hard-reset, or power-cycle"})
                return
            append_audit(actor, f"ipmi.power.{action}", "nas", "triggered", "confirmed by operator")
            rc, out, err = run_cmd(cmd, timeout=10)
            self._send_json(200 if rc == 0 else 500, {"ok": rc == 0, "action": action, "message": out.strip() or err.strip()})

        else:
            self._send_json(404, {"error": f"unknown endpoint: {path}"})


def main() -> None:
    server = ThreadingHTTPServer((CONFIG["listen_host"], CONFIG["listen_port"]), ConsoleApiHandler)
    print(f"nas-console-api listening on {CONFIG['listen_host']}:{CONFIG['listen_port']}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
