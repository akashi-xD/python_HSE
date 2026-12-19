import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import requests

from analysis import action, risk_level, score, summarize
from main import main
from outputs import telegram
from sources import load_eve, vt_lookup


class AnalysisTests(unittest.TestCase):
    def test_confirmed_zero_is_not_an_outage(self):
        row = dict(ip="192.0.2.8", alerts=6, dns_requests=0, severity=1)
        known = score(row, 0)
        unknown = score(row, None)
        self.assertEqual((known["risk_score"], known["level"]), (46, "medium"))
        self.assertEqual((unknown["risk_score"], unknown["status"]), (76.67, "partial"))
        self.assertEqual(action(unknown), "warn_unverified")

    def test_complete_critical_only_simulates_block(self):
        row = score(dict(ip="192.0.2.8", alerts=6, dns_requests=0, severity=1), 5)
        self.assertEqual(row["risk_score"], 86)
        self.assertEqual(action(row), "simulate_block_and_notify")

    def test_dns_only_does_not_invent_severity(self):
        events = [dict(ip="192.0.2.9", kind="dns", severity=None) for _ in range(5)]
        candidate, = summarize(events, 2, 5)
        row = score(candidate, None)
        self.assertIsNone(row["risk_score"])
        self.assertEqual(row["status"], "insufficient_data")

    def test_risk_boundaries(self):
        self.assertEqual([risk_level(x) for x in (24.999, 25, 50, 75)],
                         ["low", "medium", "high", "critical"])


class ResilienceTests(unittest.TestCase):
    def test_bad_line_and_dns_response(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "eve.json"
            rows = [
                dict(event_type="dns", src_ip="192.0.2.10", dns={"type": "query"}),
                dict(event_type="dns", src_ip="192.0.2.11", dns={"type": "response"}),
            ]
            path.write_text("\n".join(map(json.dumps, rows)) + "\ninvalid\n", encoding="utf-8")
            records, state = load_eve(path)
            self.assertEqual([r["ip"] for r in records], ["192.0.2.10"])
            self.assertEqual((state["state"], state["skipped"]), ("partial", 1))
            self.assertEqual(load_eve(path.with_name("missing"))[1]["state"], "unavailable")

    def test_rate_limit_stops_without_inventing_zero(self):
        http = Mock()
        http.get.return_value.status_code = 429
        data, info = vt_lookup("DUMMY", "1.1.1.1,8.8.8.8", ["1.1.1.1", "8.8.8.8"], 1, http)
        self.assertEqual((data, info["state"]), ({}, "unavailable"))
        self.assertEqual(http.get.call_count, 1)

    def test_live_adapter_ignores_private_ip_and_parses_confirmed_zero(self):
        http = Mock()
        http.get.return_value.status_code = 200
        http.get.return_value.json.return_value = {
            "data": {"attributes": {"last_analysis_stats": {"malicious": 0}}}
        }
        data, info = vt_lookup("DUMMY", "1.1.1.1,10.0.0.1", ["1.1.1.1", "10.0.0.1"], 1, http)
        self.assertEqual((data, info["state"]), ({"1.1.1.1": 0}, "ok"))
        self.assertEqual(http.get.call_count, 1)

    def test_timeout_does_not_disclose_token(self):
        marker = "DUMMY_SECRET_DO_NOT_LOG"
        http = Mock()
        http.post.side_effect = requests.Timeout("https://api.telegram.org/bot" + marker + "/sendMessage")
        with self.assertLogs("outputs", level="WARNING") as captured:
            result = telegram("demo", marker, "0", 1, http)
        self.assertEqual(result, "timeout")
        self.assertNotIn(marker, " ".join(captured.output))

    def test_demo_creates_json_and_two_pngs(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder)
            self.assertEqual(main(["--demo", "--output", folder]), 0)
            report = json.loads((out / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["sources"]["virustotal"]["state"], "simulated")
            self.assertEqual(report["sources"]["suricata"]["state"], "ok")
            self.assertEqual(report["telegram"], "disabled")
            self.assertEqual(len(report["findings"]), 5)
            for name in ("top_ips.png", "risk_levels.png"):
                self.assertEqual((out / name).read_bytes()[:8], b"\x89PNG\r\n\x1a\n")

    def test_cli_429_preserves_local_report_and_graphs(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(
            "os.environ", {"VT_API_KEY": "DUMMY", "VT_ALLOWED_IPS": "1.1.1.1"}
        ), patch("sources.requests.get") as get:
            get.return_value.status_code = 429
            out = Path(folder)
            log_path = Path(__file__).resolve().parents[1] / "data/eve.json"
            self.assertEqual(main(["--logs", str(log_path), "--output", folder,
                                   "--format", "csv"]), 0)
            self.assertIn("1.1.1.1", (out / "report.csv").read_text(encoding="utf-8-sig"))
            report = json.loads((out / "report_metadata.json").read_text(encoding="utf-8"))
            self.assertEqual(report["sources"]["suricata"]["state"], "ok")
            self.assertEqual(report["sources"]["virustotal"]["state"], "unavailable")
            self.assertTrue((out / "risk_levels.png").is_file())


if __name__ == "__main__":
    unittest.main()
