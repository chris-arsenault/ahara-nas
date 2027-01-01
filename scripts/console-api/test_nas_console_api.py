#!/usr/bin/env python3
"""Unit tests for nas_console_api.py (parsers, input validation, audit trail)."""

import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

import nas_console_api as api


SAMPLE_ZPOOL_STATUS = """
  pool: data
 state: ONLINE
  scan: scrub repaired 0B in 00:14:22 with 0 errors on Sun Dec 20 02:14:22 2026
config:

	NAME                                             STATE     READ WRITE CKSUM
	data                                             ONLINE       0     0     0
	  mirror-0                                       ONLINE       0     0     0
	    ata-SAMSUNG_MZ7WD960HAGP-00003_S186NYADC03134  ONLINE     0     0     0
	    ata-SAMSUNG_MZ7WD960HAGP-00003_S186NYADC00038  ONLINE     0     0     2
	  mirror-1                                       ONLINE       0     0     0
	    ata-SAMSUNG_MZ7WD960HAGP-00003_S186NYADC00086  ONLINE     0     0     0
	    ata-SAMSUNG_MZ7WD960HAGP-00003_S186NYADC00076  ONLINE     0     0     0

errors: No known data errors
"""

SAMPLE_IPMI_SDR = """
CPU1 Temp        | 01h | ok  |  3.1 | 44 degrees C
System Temp      | 0Ah | ok  |  7.1 | 31 degrees C
FAN1             | 41h | ok  | 29.1 | 3200 RPM
PW Consumption   | C0h | ok  | 19.1 | 142 Watts
12V              | 30h | ok  |  7.1 | 12.08 Volts
"""

SAMPLE_SMART_JSON = {
    "model_name": "SAMSUNG MZ7WD960HAGP-00003",
    "serial_number": "S186NYADC03134",
    "device": {"protocol": "ATA"},
    "user_capacity": {"bytes": 960197124096},
    "smart_status": {"passed": True},
    "temperature": {"current": 34},
    "power_on_time": {"hours": 18240},
    "ata_smart_attributes": {
        "table": [
            {"name": "Reallocated_Sector_Ct", "value": 100, "raw": {"value": 0}},
            {"name": "Current_Pending_Sector", "value": 100, "raw": {"value": 0}},
            {"name": "UDMA_CRC_Error_Count", "value": 100, "raw": {"value": 1}},
            {"name": "Wear_Leveling_Count", "value": 92, "raw": {"value": 8}},
        ]
    },
    "ata_smart_self_test_log": {
        "standard": {
            "table": [
                {"type": {"string": "Short offline"}, "status": {"string": "Completed without error", "passed": True}, "lifetime_hours": 18200}
            ]
        }
    },
}


class TestParsersAndApi(unittest.TestCase):
    def test_parse_zpool_status(self):
        parsed = api.parse_zpool_status(SAMPLE_ZPOOL_STATUS)
        self.assertEqual(parsed["name"], "data")
        self.assertEqual(parsed["state"], "ONLINE")
        self.assertIn("scrub repaired 0B", parsed["scan"])
        self.assertEqual(len(parsed["vdevs"]), 7)
        err_disk = [v for v in parsed["vdevs"] if "00038" in v["name"]][0]
        self.assertEqual(err_disk["cksum_errors"], 2)

    def test_parse_smartctl_disk(self):
        disk = api.parse_smartctl_disk("/dev/sda", SAMPLE_SMART_JSON)
        self.assertEqual(disk["model"], "SAMSUNG MZ7WD960HAGP-00003")
        self.assertTrue(disk["smart_passed"])
        self.assertEqual(disk["temperature_c"], 34)
        self.assertEqual(disk["wear_pct"], 8)
        self.assertEqual(disk["crc_errors"], 1)
        self.assertEqual(len(disk["self_tests"]), 1)

    def test_parse_ipmi_sdr(self):
        sensors = api.parse_ipmi_sdr(SAMPLE_IPMI_SDR)
        cats = {s["name"]: s["category"] for s in sensors}
        self.assertEqual(cats["CPU1 Temp"], "temperature")
        self.assertEqual(cats["FAN1"], "fan")
        self.assertEqual(cats["PW Consumption"], "power")
        self.assertEqual(cats["12V"], "voltage")
        pw = [s for s in sensors if s["name"] == "PW Consumption"][0]
        self.assertEqual(pw["value"], 142.0)

    def test_http_validation_and_audit(self):
        with tempfile.TemporaryDirectory() as td:
            api.CONFIG["audit_log"] = os.path.join(td, "audit.jsonl")
            server = api.ThreadingHTTPServer(("127.0.0.1", 0), api.ConsoleApiHandler)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                # Health endpoint
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health") as r:
                    self.assertEqual(r.status, 200)
                    self.assertTrue(json.loads(r.read())["ok"])

                # Reject bad snapshot name
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/zfs/snapshot",
                    data=json.dumps({"dataset": "data/shares", "name": "bad;rm -rf /"}).encode(),
                    headers={"Content-Type": "application/json", "x-actor": "chris"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req)
                self.assertEqual(ctx.exception.code, 400)

                # Reject IPMI power without exact confirmation token
                req2 = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/ipmi/power",
                    data=json.dumps({"action": "hard-reset", "confirm": "yes"}).encode(),
                    headers={"Content-Type": "application/json", "x-actor": "chris"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx2:
                    urllib.request.urlopen(req2)
                self.assertEqual(ctx2.exception.code, 400)

                # Reject untriggerable systemd unit
                req3 = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/maintenance/run",
                    data=json.dumps({"unit": "sshd.service"}).encode(),
                    headers={"Content-Type": "application/json", "x-actor": "chris"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx3:
                    urllib.request.urlopen(req3)
                self.assertEqual(ctx3.exception.code, 400)

                # Reject K3s logs shell/path injection in namespace/pod/container
                with self.assertRaises(urllib.error.HTTPError) as ctx4:
                    urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/api/k3s/logs?namespace=default&pod=bad;id"
                    )
                self.assertEqual(ctx4.exception.code, 400)

                # Reject K3s rollout restart with disallowed kind or invalid name
                req5 = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/k3s/restart",
                    data=json.dumps({"namespace": "default", "kind": "secret", "name": "foo"}).encode(),
                    headers={"Content-Type": "application/json", "x-actor": "chris"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx5:
                    urllib.request.urlopen(req5)
                self.assertEqual(ctx5.exception.code, 400)

                # Reject ZFS snapshot path traversal outside pool
                req6 = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/zfs/snapshot",
                    data=json.dumps({"dataset": "rpool/root", "name": "snap1"}).encode(),
                    headers={"Content-Type": "application/json", "x-actor": "chris"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx6:
                    urllib.request.urlopen(req6)
                self.assertEqual(ctx6.exception.code, 400)

                # Audit log read works
                api.append_audit("chris", "zfs.scrub.start", "data", "ok", "started")
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/audit") as r:
                    entries = json.loads(r.read())
                    self.assertEqual(len(entries), 1)
                    self.assertEqual(entries[0]["actor"], "chris")
            finally:
                server.shutdown()
                server.server_close()

    def test_send_test_alert_endpoint(self):
        received = []

        class FakeAlertmanager(api.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                received.append((self.path, json.loads(self.rfile.read(length).decode("utf-8"))))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")

        with tempfile.TemporaryDirectory() as td:
            api.CONFIG["audit_log"] = os.path.join(td, "audit.jsonl")
            am = api.ThreadingHTTPServer(("127.0.0.1", 0), FakeAlertmanager)
            prev_am_url = api.CONFIG["alertmanager_url"]
            api.CONFIG["alertmanager_url"] = f"http://127.0.0.1:{am.server_address[1]}"
            server = api.ThreadingHTTPServer(("127.0.0.1", 0), api.ConsoleApiHandler)
            t_am = threading.Thread(target=am.serve_forever, daemon=True)
            t_api = threading.Thread(target=server.serve_forever, daemon=True)
            t_am.start()
            t_api.start()
            try:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{server.server_address[1]}/api/alerts/test",
                    data=b"{}",
                    headers={"Content-Type": "application/json", "x-actor": "chris"},
                    method="POST",
                )
                with urllib.request.urlopen(req) as r:
                    self.assertEqual(r.status, 200)
                    body = json.loads(r.read())
                    self.assertTrue(body["ok"])
                self.assertEqual(len(received), 1)
                self.assertEqual(received[0][0], "/api/v2/alerts")
                self.assertEqual(received[0][1][0]["labels"]["alertname"], "ConsoleTestAlert")
            finally:
                api.CONFIG["alertmanager_url"] = prev_am_url
                server.shutdown()
                server.server_close()
                am.shutdown()
                am.server_close()

    def test_backups_and_network_endpoints(self):
        sulion_calls = []

        class FakeSulion(api.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == "/api/admin/archive":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(
                        json.dumps(
                            {
                                "store": "sulion-archive-test",
                                "last_cycle_completed_at": "2027-01-01T00:00:00Z",
                                "archived_sessions": 42,
                                "purged_sessions": 38,
                            }
                        ).encode()
                    )
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self):
                sulion_calls.append(self.path)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"queued": True}).encode())

        with tempfile.TemporaryDirectory() as td:
            bdir = os.path.join(td, "backups")
            os.makedirs(bdir)
            with open(os.path.join(bdir, "obs-loki.json"), "w") as fh:
                json.dump(
                    {
                        "target": "obs-loki",
                        "timestamp": 1798761600,
                        "last_success_timestamp": 1798761600,
                        "status": "ok",
                        "exit_code": 0,
                        "duration_seconds": 9,
                        "total_bytes": 1048576,
                        "data_added_bytes": 4096,
                        "snapshot_count": 12,
                        "message": "ok",
                    },
                    fh,
                )
            prev_bdir = api.CONFIG["backup_dir"]
            prev_sul = api.CONFIG["sulion_url"]
            prev_vm = api.CONFIG["vm_url"]
            sul_srv = api.ThreadingHTTPServer(("127.0.0.1", 0), FakeSulion)
            api.CONFIG["backup_dir"] = bdir
            api.CONFIG["sulion_url"] = f"http://127.0.0.1:{sul_srv.server_address[1]}"
            api.CONFIG["vm_url"] = "http://127.0.0.1:1"
            api.CONFIG["audit_log"] = os.path.join(td, "audit.jsonl")
            server = api.ThreadingHTTPServer(("127.0.0.1", 0), api.ConsoleApiHandler)
            threading.Thread(target=sul_srv.serve_forever, daemon=True).start()
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                # Unified /api/backups returns restic + sulion + trust + house-sensors
                with urllib.request.urlopen(f"http://127.0.0.1:{server.server_address[1]}/api/backups") as r:
                    self.assertEqual(r.status, 200)
                    bdata = json.loads(r.read())
                self.assertEqual(bdata["bandwidth_cap_mbps"], 10)
                by_id = {t["id"]: t for t in bdata["targets"]}
                self.assertEqual(by_id["obs-loki"]["status"], "ok")
                self.assertEqual(by_id["obs-loki"]["snapshot_count"], 12)
                self.assertEqual(by_id["sulion"]["status"], "ok")
                self.assertIn("42 archived", by_id["sulion"]["detail"])
                self.assertIn("trust-secrets", by_id)
                self.assertIn("house-sensors-raw", by_id)

                # Trigger sulion run + verify
                for ep in ("/api/backups/run", "/api/backups/verify"):
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{server.server_address[1]}{ep}",
                        data=json.dumps({"target": "sulion"}).encode(),
                        headers={"Content-Type": "application/json", "x-actor": "chris"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req) as r:
                        self.assertTrue(json.loads(r.read())["ok"])
                self.assertEqual(sulion_calls, ["/api/admin/archive/run", "/api/admin/archive/verify"])

                # Reject unknown backup target
                req_bad = urllib.request.Request(
                    f"http://127.0.0.1:{server.server_address[1]}/api/backups/run",
                    data=json.dumps({"target": "bogus;rm"}).encode(),
                    headers={"Content-Type": "application/json", "x-actor": "chris"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req_bad)
                self.assertEqual(ctx.exception.code, 400)

                # /api/network degrades cleanly when VM unreachable
                with urllib.request.urlopen(f"http://127.0.0.1:{server.server_address[1]}/api/network") as r:
                    self.assertEqual(r.status, 200)
                    ndata = json.loads(r.read())
                self.assertIn("wireguard", ndata)
                self.assertIn("suricata", ndata)
                self.assertIn("flows_24h", ndata)
            finally:
                api.CONFIG["backup_dir"] = prev_bdir
                api.CONFIG["sulion_url"] = prev_sul
                api.CONFIG["vm_url"] = prev_vm
                server.shutdown()
                server.server_close()
                sul_srv.shutdown()
                sul_srv.server_close()

    def test_loki_logs_endpoints(self):
        class FakeLoki(api.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path.startswith("/loki/api/v1/label/unit/values"):
                    body = {"status": "success", "data": ["nas-backup-obs-loki.service", "nas-update.service"]}
                elif self.path.startswith("/loki/api/v1/label/"):
                    body = {"status": "success", "data": ["ahara-nas"]}
                elif self.path.startswith("/loki/api/v1/query_range"):
                    body = {
                        "status": "success",
                        "data": {
                            "result": [
                                {
                                    "stream": {"host": "ahara-nas", "unit": "nas-backup-obs-loki.service", "level": "err"},
                                    "values": [
                                        ["1798780000000000000", "line one"],
                                        ["1798780005000000000", "line two"],
                                    ],
                                }
                            ]
                        },
                    }
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(body).encode())

        loki_srv = api.ThreadingHTTPServer(("127.0.0.1", 0), FakeLoki)
        prev_loki = api.CONFIG["loki_url"]
        api.CONFIG["loki_url"] = f"http://127.0.0.1:{loki_srv.server_address[1]}"
        server = api.ThreadingHTTPServer(("127.0.0.1", 0), api.ConsoleApiHandler)
        threading.Thread(target=loki_srv.serve_forever, daemon=True).start()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{server.server_address[1]}/api/logs/labels") as r:
                ldata = json.loads(r.read())
            self.assertTrue(ldata["available"])
            self.assertIn("nas-backup-obs-loki.service", ldata["labels"]["unit"])

            with urllib.request.urlopen(
                f"http://127.0.0.1:{server.server_address[1]}/api/logs/query?query=%7Bhost%3D%22ahara-nas%22%7D&limit=10"
            ) as r:
                qdata = json.loads(r.read())
            self.assertEqual(qdata["count"], 2)
            self.assertEqual(qdata["entries"][0]["line"], "line two")
            self.assertEqual(qdata["entries"][0]["labels"]["unit"], "nas-backup-obs-loki.service")
        finally:
            api.CONFIG["loki_url"] = prev_loki
            server.shutdown()
            server.server_close()
            loki_srv.shutdown()
            loki_srv.server_close()

    def test_ipmi_intrusion_reset_endpoint(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as td:
            api.CONFIG["audit_log"] = os.path.join(td, "audit.jsonl")
            server = api.ThreadingHTTPServer(("127.0.0.1", 0), api.ConsoleApiHandler)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                with patch.object(api.os.path, "exists", return_value=True), patch.object(
                    api, "run_cmd", return_value=(0, "", "")
                ) as mock_cmd:
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{server.server_address[1]}/api/ipmi/intrusion-reset",
                        data=b"{}",
                        headers={"Content-Type": "application/json", "x-actor": "chris"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req) as r:
                        self.assertEqual(r.status, 200)
                        body = json.loads(r.read())
                    self.assertTrue(body["ok"])
                    mock_cmd.assert_called_once_with(["ipmitool", "raw", "0x30", "0x03"], timeout=15)
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
