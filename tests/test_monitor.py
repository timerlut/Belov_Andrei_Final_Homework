"""Автотесты анализа, источников, реагирования и отказоустойчивости."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import pandas as pd
import requests

from analysis import analyze, calculate_risk, risk_level, summarize_events
from response import respond, send_telegram
from sources import EVENT_COLUMNS, fetch_vt_ip, load_suricata, load_live_vt


class AnalysisTests(unittest.TestCase):
    def setUp(self):
        self.config = {
            "dns_threshold": 10,
            "malicious_threshold": 1,
            "suspicious_threshold": 2
        }

    def test_dns_uses_minutes_not_total(self):
        # 6 + 6 запросов за две минуты: пиковое значение равно 6.
        rows = []
        for minute in ("10:00", "10:01"):
            for _ in range(6):
                rows.append({
                    "ip": "192.0.2.1",
                    "timestamp": f"2026-12-16T{minute}:00+00:00",
                    "event_type": "dns",
                    "severity": 0
                })
        frame = pd.DataFrame(rows)
        summary = summarize_events(frame)["192.0.2.1"]
        self.assertEqual(summary["dns_count"], 12)
        self.assertEqual(summary["peak_dns_per_minute"], 6)
        self.assertEqual(analyze(frame, {}, self.config), [])

    def test_risk_formula_and_limit(self):
        self.assertEqual(calculate_risk(12, 2, 5, 4, 10), (18, 20, 28, 66))
        self.assertEqual(calculate_risk(100, 1, 100, 10, 10)[-1], 100)
        self.assertEqual(calculate_risk(0, 3, None, None, 10)[-1], 10)

    def test_risk_level_boundaries(self):
        cases = {
            0: "low", 24: "low", 25: "medium", 49: "medium",
            50: "high", 74: "high", 75: "critical", 100: "critical"
        }
        for score, expected in cases.items():
            with self.subTest(score=score):
                self.assertEqual(risk_level(score), expected)

    def test_ip_correlation(self):
        frame = pd.DataFrame([{
            "ip": "192.0.2.1", "timestamp": "2026-12-16T10:00:00Z",
            "event_type": "alert", "severity": 1
        }])
        reputation = {
            "192.0.2.1": {"malicious": 5, "suspicious": 0,
                          "vt_status": "demo"}
        }
        result = analyze(frame, reputation, self.config)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["risk_score"], 50)
        self.assertTrue(result[0]["observed_in_log"])
        self.assertEqual(result[0]["vt_status"], "demo")

    def test_missing_reputation_preserves_log_threat(self):
        frame = pd.DataFrame([{
            "ip": "192.0.2.1", "timestamp": "2026-12-16T10:00:00Z",
            "event_type": "alert", "severity": 1
        }])
        threats = analyze(frame, {}, self.config)
        self.assertEqual(threats[0]["vt_status"], "not_checked")
        self.assertIsNone(threats[0]["vt_malicious"])
        self.assertEqual(threats[0]["risk_score"], 30)

    def test_missing_log_preserves_reputation_threat(self):
        frame = pd.DataFrame(columns=EVENT_COLUMNS)
        reputation = {
            "192.0.2.1": {"malicious": 5, "suspicious": 0,
                          "vt_status": "demo"}
        }
        threats = analyze(frame, reputation, self.config)
        self.assertEqual(len(threats), 1)
        self.assertFalse(threats[0]["observed_in_log"])
        self.assertEqual(threats[0]["risk_score"], 20)


class SourceTests(unittest.TestCase):
    def test_missing_log(self):
        with tempfile.TemporaryDirectory() as directory:
            frame, info = load_suricata(Path(directory) / "missing.log")
        self.assertTrue(frame.empty)
        self.assertEqual(info["status"], "unavailable")

    def test_corrupted_lines_and_dns_response(self):
        event = {
            "timestamp": "2026-12-16T10:00:00Z",
            "event_type": "dns",
            "src_ip": "192.0.2.1",
            "dns": {"type": "request"}
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "eve.log"
            with path.open("wb") as file:
                file.write(b"broken JSON\n\xff\n")
                file.write(json.dumps(event).encode() + b"\n")
                event["dns"]["type"] = "response"
                file.write(json.dumps(event).encode() + b"\n")
            frame, info = load_suricata(path)
        self.assertEqual(len(frame), 1)
        self.assertEqual(info["invalid_lines"], 2)
        self.assertEqual(info["ignored_events"], 1)
        self.assertEqual(info["status"], "partial")

    @patch("sources.requests.get")
    def test_vt_success_and_request(self, get):
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = {
            "data": {"attributes": {
                "last_analysis_stats": {"malicious": 3, "suspicious": 2}
            }}
        }
        result = fetch_vt_ip("8.8.8.8", "test-only", 5)
        self.assertEqual(result["vt_status"], "api")
        self.assertEqual(result["malicious"], 3)
        get.assert_called_once_with(
            "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8",
            headers={"x-apikey": "test-only"}, timeout=5,
            allow_redirects=False
        )

    @patch("sources.requests.get")
    def test_vt_timeout_and_connection(self, get):
        get.side_effect = requests.Timeout()
        self.assertEqual(
            fetch_vt_ip("8.8.8.8", "test-only", 5)["vt_status"], "timeout"
        )
        get.side_effect = requests.ConnectionError()
        self.assertEqual(
            fetch_vt_ip("8.8.8.8", "test-only", 5)["vt_status"], "http_error"
        )

    @patch("sources.requests.get")
    def test_vt_429_stops_further_requests(self, get):
        get.return_value = Mock(status_code=429)
        config = {
            "vt_api_key": "test-only", "timeout": 5, "max_api_checks": 3,
            "live_ips": ["192.168.1.1", "8.8.8.8", "1.1.1.1"]
        }
        results, info = load_live_vt(config)
        self.assertEqual(results["8.8.8.8"]["vt_status"], "rate_limited")
        self.assertEqual(info["checked_ips"], 0)
        self.assertEqual(get.call_count, 1)

    @patch("sources.requests.get")
    def test_live_checks_only_allowed_observed_ips(self, get):
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = {
            "data": {"attributes": {
                "last_analysis_stats": {"malicious": 0, "suspicious": 0}
            }}
        }
        config = {
            "vt_api_key": "test-only", "timeout": 5, "max_api_checks": 3,
            "live_ips": ["8.8.8.8", "1.1.1.1"]
        }
        results, info = load_live_vt(config, ["1.1.1.1", "9.9.9.9"])
        self.assertEqual(list(results), ["1.1.1.1"])
        self.assertEqual(info["checked_ips"], 1)
        self.assertEqual(get.call_count, 1)

    @patch("sources.requests.get")
    def test_vt_invalid_response(self, get):
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = {}
        self.assertEqual(
            fetch_vt_ip("8.8.8.8", "test-only", 5)["vt_status"],
            "invalid_response"
        )


class ResponseTests(unittest.TestCase):
    def test_actions_for_all_levels(self):
        threats = [
            {"ip": "192.0.2.1", "risk_level": level, "risk_score": score}
            for level, score in (("low", 10), ("medium", 30),
                                 ("high", 60), ("critical", 90))
        ]
        respond(threats, {}, "demo")
        self.assertEqual(
            [threat["action"] for threat in threats],
            ["log", "manual_review", "notify", "simulate_block_and_notify"]
        )
        self.assertEqual(
            [threat["notification_status"] for threat in threats],
            ["not_required", "not_required", "simulated", "simulated"]
        )

    @patch("response.requests.post")
    def test_telegram_api(self, post):
        post.return_value = Mock(status_code=200)
        post.return_value.json.return_value = {"ok": True}
        config = {"telegram_bot_token": "test-only",
                  "telegram_chat_id": "test-chat", "timeout": 5}
        self.assertEqual(send_telegram("test message", config), "sent")
        post.assert_called_once_with(
            "https://api.telegram.org/bottest-only/sendMessage",
            json={"chat_id": "test-chat", "text": "test message"},
            timeout=5, allow_redirects=False
        )


if __name__ == "__main__":
    unittest.main()
