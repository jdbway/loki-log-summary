import datetime
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from app import (
    Config,
    LLMSettings,
    LogEntry,
    active_llm_settings,
    collapse_repeats,
    extract_json,
    query_loki,
    request_llm,
    select_entries,
)
from report import (
    analyze,
    failed_report,
    normalize_report,
    render_entries,
    render_html,
    report_config,
    schedule_times,
    source_summary,
    summary_for,
)


class AppTests(unittest.TestCase):
    def test_anthropic_request_uses_messages_api(self):
        settings = LLMSettings(
            name="claude",
            provider="anthropic",
            base_url="https://api.anthropic.com/v1",
            model="claude-sonnet-5",
            api_key="test-key",
            api_key_file="",
            api_key_env="",
            max_analysis_lines=20,
            max_prompt_chars=1000,
            max_output_tokens=100,
            timeout_seconds=30,
        )
        with patch("app.request_json", return_value={"content": [{"type": "text", "text": "{}"}]}) as request:
            self.assertEqual(request_llm(settings, "prompt"), "{}")
        request.assert_called_once()
        self.assertEqual(request.call_args.args[0], "https://api.anthropic.com/v1/messages")
        self.assertEqual(request.call_args.kwargs["extra_headers"]["x-api-key"], "test-key")
        self.assertEqual(request.call_args.kwargs["payload"]["model"], "claude-sonnet-5")

    def test_schedule_times_are_validated_and_sorted(self):
        self.assertEqual(schedule_times("20:00,12:00,invalid,12:00,25:00"), [(12, 0), (20, 0)])

    def test_query_loki_uses_configured_timeout(self):
        config = Config(loki_timeout_seconds=180)
        with patch("app.request_json", return_value={"data": {"result": []}}) as request:
            self.assertEqual(query_loki(config, 1, 2), [])
        self.assertEqual(request.call_args.kwargs["timeout"], 180)

    def test_report_config_loki_timeout_is_overridable(self):
        with patch.dict(os.environ, {"REPORT_LOKI_TIMEOUT_SECONDS": "95"}):
            self.assertEqual(report_config().loki_timeout_seconds, 95)
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("REPORT_LOKI_TIMEOUT_SECONDS", None)
            self.assertEqual(report_config().loki_timeout_seconds, 180)

    def test_report_counts_are_derived_from_findings(self):
        report = normalize_report({"headline": "degraded", "findings": [
            {"severity": "critical", "title": "Outage"},
            {"severity": "invalid", "title": "Noise"},
        ]}, [])
        self.assertEqual(report["counts"], {"critical": 1, "high": 0, "medium": 0, "low": 1})

    def test_report_preserves_string_findings_from_llm(self):
        report = normalize_report({"findings": ["Prowlarr returned 401 Unauthorized", "Refresh the API key"]}, [])
        self.assertEqual(report["counts"]["medium"], 1)
        self.assertIn("Prowlarr", report["findings"][0]["title"])

    def test_report_rejects_truncated_llm_json(self):
        config = Config(llm_config_path="/does/not/exist")
        entries = [LogEntry(1, {"host": "nixos"}, "error evidence")]
        with patch("report.request_llm", return_value='{"headline":"incomplete"'):
            with self.assertRaisesRegex(ValueError, "invalid or truncated JSON"):
                analyze(config, entries)

    def test_failed_report_is_not_presented_as_healthy(self):
        with TemporaryDirectory() as directory:
            with patch("report.ReportConfig.report_dir", Path(directory)):
                summary = failed_report(
                    "Test",
                    __import__("datetime").datetime(2026, 1, 1),
                    ValueError("invalid or truncated JSON"),
                    16,
                    [LogEntry(1, {"host": "nixos"}, "error evidence")],
                )
            self.assertEqual(summary["counts"]["critical"], 1)
            self.assertIn("unavailable", summary["headline"])

    def test_active_profile_overrides_environment_defaults(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "profiles.json"
            path.write_text(
                '{"active":"cloud","profiles":{"cloud":{"provider":"openai_compatible",'
                '"base_url":"https://example.test/v1","model":"test-model",'
                '"max_prompt_chars":24000}}}',
                encoding="utf-8",
            )
            settings = active_llm_settings(Config(llm_config_path=str(path)))
        self.assertEqual(settings.name, "cloud")
        self.assertEqual(settings.provider, "openai_compatible")
        self.assertEqual(settings.model, "test-model")
        self.assertEqual(settings.max_prompt_chars, 24000)

    def test_extract_json_from_markdown_fence(self):
        self.assertEqual(
            extract_json('```json\n{"status":"normal"}\n```'),
            {"status": "normal"},
        )

    def test_collapse_repeats(self):
        entries = [
            LogEntry(1, {"container": "grafana"}, "same"),
            LogEntry(2, {"container": "grafana"}, "same"),
            LogEntry(3, {"container": "grafana"}, "different"),
        ]
        collapsed = collapse_repeats(entries)
        self.assertEqual([count for _, count in collapsed], [2, 1])

    def test_select_entries_prioritizes_errors(self):
        entries = [
            LogEntry(i, {"detected_level": "info"}, f"info-{i}") for i in range(10)
        ]
        entries.append(LogEntry(20, {"detected_level": "error"}, "failure"))
        selected = select_entries(entries, 3)
        self.assertIn("failure", [entry.line for entry, _ in selected])


if __name__ == "__main__":
    unittest.main()


class RedactionTests(unittest.TestCase):
    """The provider must never see a credential, and the report must not degrade."""

    def _entries(self):
        return [
            LogEntry(1_700_000_000_000_000_000, {"host": "docker-pve3", "container": "grafana"},
                     "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEF123ghi"),
            LogEntry(1_700_000_001_000_000_000, {"host": "docker-pve3", "container": "loki"},
                     "connect 192.168.5.24:3100 refused"),
            LogEntry(1_700_000_002_000_000_000, {"host": "GNS-v2", "unit": "gns3.service"},
                     "gns3.service failed: stale bind IP 192.168.5.17"),
        ]

    def test_secrets_never_reach_the_prompt(self):
        from redact import Redactor
        entries = self._entries()
        redactor = Redactor.from_entries(entries)
        scrubbed = redactor.scrub(render_entries(collapse_repeats(entries)))
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", scrubbed)
        self.assertNotIn("192.168.5.24", scrubbed)
        self.assertEqual(redactor.residual_risks(scrubbed), [])

    def test_pseudonyms_are_stable_so_correlation_survives(self):
        from redact import Redactor
        entries = self._entries()
        redactor = Redactor.from_entries(entries)
        scrubbed = redactor.scrub(render_entries(collapse_repeats(entries)))
        # docker-pve3 appears on two lines; both must carry the SAME placeholder,
        # or the model loses the only signal that links them.
        host_token = redactor.maps["host"]["docker-pve3"]
        self.assertEqual(scrubbed.count(host_token), 2)
        self.assertNotEqual(host_token, redactor.maps["host"]["GNS-v2"])
        # Error text is untouched - the report is only as good as what survives.
        self.assertIn("refused", scrubbed)
        self.assertIn("gns3.service failed", scrubbed)

    def test_tuned_rules_share_the_evidence_pseudonyms(self):
        from redact import Redactor
        from report import TUNED_RULES
        entries = self._entries()
        redactor = Redactor.from_entries(entries)
        evidence = redactor.scrub(render_entries(collapse_repeats(entries)))
        rules = redactor.scrub(TUNED_RULES)
        # The GNS-v2 rule must name the same placeholder the evidence uses,
        # otherwise the rule silently stops matching anything.
        token = redactor.maps["host"]["GNS-v2"]
        self.assertIn(token, rules)
        self.assertIn(token, evidence)
        self.assertNotIn("GNS-v2", rules)

    def test_response_is_restored_to_real_names(self):
        from redact import Redactor
        entries = self._entries()
        redactor = Redactor.from_entries(entries)
        redactor.scrub(render_entries(collapse_repeats(entries)))
        token = redactor.maps["host"]["docker-pve3"]
        restored = redactor.restore_obj(
            {"headline": f"{token} is unhealthy",
             "findings": [{"host": token, "evidence": [f"{token} refused"]}]})
        self.assertEqual(restored["headline"], "docker-pve3 is unhealthy")
        self.assertEqual(restored["findings"][0]["host"], "docker-pve3")
        self.assertEqual(restored["findings"][0]["evidence"], ["docker-pve3 refused"])

    def test_disabled_is_a_passthrough(self):
        from redact import Redactor
        redactor = Redactor.from_entries(self._entries(), enabled=False)
        text = "token=hunter2 on 192.168.5.24"
        self.assertEqual(redactor.scrub(text), text)
        self.assertEqual(redactor.restore(text), text)


class ReportEvidenceRedactionTests(unittest.TestCase):
    """recent_evidence is published on the report page and in latest-report.json.

    It gets the same credential DROP the LLM prompt gets, while the identifiers
    a human needs (hosts, IPs, container ids) stay exactly as written."""

    def _secrets(self):
        # Synthetic values, built at runtime so no secret-shaped literal ever
        # lands in this file: a sequential 32-hex api key in a URL (the shape
        # that was observed leaking), a named password, and a bearer token.
        apikey = "".join(f"{i:02x}" for i in range(16))
        password = "[[REDACTED-named-secret]]" + "2stars"
        bearer = "synthetic" + "bearertoken1234567890"
        return apikey, password, bearer

    def _entries(self):
        apikey, password, bearer = self._secrets()
        return [
            LogEntry(1_700_000_000_000_000_000, {"host": "docker-pve3", "service_name": "sonarr"},
                     f"Request failed: GET http://prowlarr:9696/prowlarr/1/api?apikey=[[REDACTED-named-secret]] 401 Unauthorized"),
            LogEntry(1_700_000_001_000_000_000, {"host": "docker-pve3", "service_name": "grafana"},
                     f"db login rejected: password=[[REDACTED-named-secret]] from 192.168.5.24"),
            LogEntry(1_700_000_002_000_000_000, {"host": "GNS-v2", "unit": "gns3.service"},
                     f"upstream auth failed: Authorization: Bearer [[REDACTED-auth-header]]"),
        ]

    def test_recent_evidence_is_scrubbed_but_stays_readable(self):
        from redact import Redactor
        apikey, password, bearer = self._secrets()
        with patch.dict(os.environ, {"REDACT_EVIDENCE": "1"}):
            evidence = source_summary(self._entries())["recent_evidence"]
            redactor = Redactor.from_entries(self._entries())
        for secret in (apikey, password, bearer):
            self.assertNotIn(secret, evidence)
        self.assertIn("[[REDACTED-named-secret]]", evidence)
        self.assertIn("[[REDACTED-auth-header]]", evidence)
        # Identifiers and diagnostics survive untouched - the report must not go blind.
        self.assertIn("docker-pve3", evidence)
        self.assertIn("192.168.5.24", evidence)
        self.assertIn("401 Unauthorized", evidence)
        self.assertIn("gns3.service", evidence)
        self.assertEqual(redactor.residual_risks(evidence), [])

    def test_published_page_and_json_carry_no_secret(self):
        apikey, password, bearer = self._secrets()
        with TemporaryDirectory() as directory:
            with patch.dict(os.environ, {"REDACT_EVIDENCE": "1"}):
                with patch("report.ReportConfig.report_dir", Path(directory)):
                    failed_report(
                        "Test",
                        datetime.datetime(2026, 1, 1),
                        ValueError("analysis failed"),
                        16,
                        self._entries(),
                    )
            page = (Path(directory) / "latest.html").read_text(encoding="utf-8")
            published = (Path(directory) / "latest-report.json").read_text(encoding="utf-8")
        for secret in (apikey, password, bearer):
            self.assertNotIn(secret, page)
            self.assertNotIn(secret, published)
        # What replaced the secrets, and what a human still needs, are both there.
        self.assertIn("[[REDACTED-named-secret]]", page)
        self.assertIn("[[REDACTED-named-secret]]", published)
        self.assertIn("192.168.5.24", page)
        self.assertIn("docker-pve3", page)

    def test_report_scrub_cannot_be_disabled(self):
        from redact import Redactor
        apikey, password, bearer = self._secrets()
        redactor = Redactor.from_entries(self._entries(), enabled=False)
        raw = render_entries(self._entries())
        # REDACT_EVIDENCE only governs the provider prompt, never the report.
        self.assertEqual(redactor.scrub(raw), raw)
        scrubbed = redactor.scrub_for_report(raw)
        for secret in (apikey, password, bearer):
            self.assertNotIn(secret, scrubbed)

    def test_json_quoted_keys_are_redacted(self):
        from redact import Redactor
        redactor = Redactor.from_entries(self._entries())
        pw = "jsonpw" + "synthetic99"
        key = "cd" * 16
        raw = '{"password": "' + pw + '", "apikey": "' + key + '"}'
        out = redactor.scrub_for_report(raw)
        self.assertNotIn(pw, out)
        self.assertNotIn(key, out)
        marker = "[[" + "REDACTED-named-secret" + "]]"
        self.assertIn(marker, out)

    def test_bare_hex_tokens_are_redacted_from_report(self):
        from redact import Redactor
        bare = "9f" * 16
        redactor = Redactor.from_entries(self._entries())
        out = redactor.scrub_for_report(f"session {bare} authenticated")
        self.assertNotIn(bare, out)
        self.assertIn("[[REDACTED-hex]]", out)

    def test_works_with_old_redact_implementations(self):
        apikey, _, _ = self._secrets()

        class LegacyWithDrop:
            @classmethod
            def from_entries(cls, entries):
                return cls()
            def _drop_secrets(self, text):
                return text.replace(apikey, "[[REDACTED-named-secret]]")
            def _sweep_entropy(self, text):
                return text

        class LegacyScrubOnly:
            @classmethod
            def from_entries(cls, entries):
                return cls()
            def scrub(self, text):
                return text.replace(apikey, "[[REDACTED-named-secret]]").replace("docker-pve3", "HOST_A")
            def restore_obj(self, text):
                return text.replace("HOST_A", "docker-pve3")

        for legacy in (LegacyWithDrop, LegacyScrubOnly):
            with patch("report.Redactor", legacy):
                evidence = source_summary(self._entries())["recent_evidence"]
            self.assertNotIn(apikey, evidence)
            self.assertIn("docker-pve3", evidence)

class FooterProfileTests(unittest.TestCase):
    """The footer names the profile that actually analyzed the run: the env
    override first, else the profiles file's active key - never a hard-coded one."""

    @staticmethod
    def _profiles(active: str) -> str:
        return (
            '{"active":"' + active + '","profiles":{'
            '"mistral":{"provider":"openai_compatible","base_url":"https://example.test/v1","model":"test-model"},'
            '"claude":{"provider":"anthropic"}}}'
        )

    def test_footer_names_the_profiles_file_active_key(self):
        with TemporaryDirectory() as directory:
            profiles = Path(directory) / "profiles.json"
            profiles.write_text(self._profiles("mistral"), encoding="utf-8")
            config = Config(llm_config_path=str(profiles), llm_active_profile="")
            with patch("report.ReportConfig.report_dir", Path(directory)):
                failed_report("Test", datetime.datetime(2026, 1, 1), ValueError("analysis failed"), 16, [], config)
            page = (Path(directory) / "latest.html").read_text(encoding="utf-8")
        self.assertIn("analysis profile: mistral", page)
        self.assertNotIn("Claude analysis profile", page)

    def test_footer_env_override_beats_the_profiles_file(self):
        with TemporaryDirectory() as directory:
            profiles = Path(directory) / "profiles.json"
            profiles.write_text(self._profiles("claude"), encoding="utf-8")
            env = {"REPORT_LLM_PROFILE": "mistral", "LLM_ACTIVE_PROFILE": "", "LLM_CONFIG_PATH": str(profiles)}
            with patch.dict(os.environ, env):
                config = report_config()
                with patch("report.ReportConfig.report_dir", Path(directory)):
                    failed_report("Test", datetime.datetime(2026, 1, 1), ValueError("analysis failed"), 16, [], config)
            page = (Path(directory) / "latest.html").read_text(encoding="utf-8")
        self.assertIn("analysis profile: mistral", page)
        self.assertNotIn("analysis profile: claude", page)
        self.assertNotIn("Claude analysis profile", page)

    def test_analyze_records_and_renders_the_profile_it_used(self):
        with TemporaryDirectory() as directory:
            profiles = Path(directory) / "profiles.json"
            profiles.write_text(self._profiles("mistral"), encoding="utf-8")
            config = Config(llm_config_path=str(profiles), llm_active_profile="")
            with patch("report.request_llm", return_value='{"headline":"ok"}'):
                report = analyze(config, [LogEntry(1, {"host": "nixos"}, "error evidence")])
            self.assertEqual(report["analysis_profile"], "mistral")
            page = render_html(report, summary_for(report, "Evening", "2026-01-01T12:00:00"))
        self.assertIn("analysis profile: mistral", page)
