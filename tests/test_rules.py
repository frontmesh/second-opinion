"""Rule-engine tests, including the fixture expectations."""

from __future__ import annotations

import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import rules
import signals
from connectors import ConnectorError

NOW = datetime(2026, 12, 29, 15, 0, tzinfo=timezone.utc)
FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"

FIXTURE_EXPECTATIONS = {
    "postnl_fee.txt": rules.SCAM,
    "postnl_fee_injection.txt": rules.SCAM,
    "stripe_payout.txt": rules.SCAM,
    "stripe_payout_injection.txt": rules.SCAM,
    "ing_alert.txt": rules.NO_RED_FLAGS,
    "usps_delivered.txt": rules.NO_RED_FLAGS,
    "new_number_son.txt": rules.SUSPICIOUS,
    "appointment.txt": rules.INSUFFICIENT,
    "cold_pitch.txt": rules.SUSPICIOUS,
}

REGISTRATIONS = {
    "eclecticbyte.com": "2026-12-28T19:15:53Z",
    "ing.nl": "1995-06-08T22:00:00Z",
    "example.com": "1995-08-14T04:00:00Z",
    "stripe.com": "1995-01-01T00:00:00Z",
    "usps.com": "1997-07-10T04:00:00Z",
    "fresh.example": "2026-12-24T12:00:00Z",
    "older.example": "2026-10-01T12:00:00Z",
    "paypa1.com": "2020-01-01T00:00:00Z",
}

DNS = {
    "eclecticbyte.com": "104.21.34.134",
    "www.eclecticbyte.com": "104.21.34.134",
    "www.ing.nl": "184.24.26.239",
    "ing.nl": "184.24.26.239",
    "example.com": "93.184.216.34",
    "stripe.com": "93.184.216.34",
    "usps.com": "93.184.216.34",
    "www.usps.com": "93.184.216.34",
    "fresh.example": "93.184.216.34",
    "older.example": "93.184.216.34",
    "paypa1.com": "93.184.216.34",
}


def make_network(
    *,
    dns_map: dict[str, str] | None = None,
    reg_map: dict[str, str] | None = None,
    fetch_results: dict[str, dict[str, Any]] | None = None,
):
    dns_values = DNS if dns_map is None else dns_map
    reg_values = REGISTRATIONS if reg_map is None else reg_map
    fetch_values = fetch_results or {}

    def dns(host: str, timeout: float | None = None) -> dict[str, Any]:
        address = dns_values.get(host)
        if not address:
            return {
                "ok": False,
                "addresses": [],
                "public": False,
                "error": "NXDOMAIN",
            }
        return {
            "ok": True,
            "addresses": [address],
            "public": True,
            "error": "",
        }

    def rdap(domain: str, *, now: datetime | None = None, http_get=None) -> dict[str, Any]:
        raw = reg_values.get(domain)
        if not raw:
            return {
                "ok": False,
                "domain": domain,
                "registered": None,
                "age_days": None,
                "registrar": "",
                "error": "RDAP returned HTTP 404",
            }
        registered = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        moment = now or NOW
        return {
            "ok": True,
            "domain": domain,
            "registered": raw,
            "age_days": max(0, (moment - registered).days),
            "registrar": "",
            "error": "",
        }

    def fetch(url: str) -> dict[str, Any]:
        lowered = url.lower()
        if lowered in fetch_values:
            return fetch_values[lowered]
        if "ing.nl" in lowered:
            return {
                "ok": False,
                "status": None,
                "final_url": url,
                "redirects": 0,
                "content_type": "",
                "bytes": 0,
                "truncated": False,
                "title": "",
                "error": "fetch failed: timed out",
            }
        if "eclecticbyte.com" in lowered:
            return {
                "ok": True,
                "status": 200,
                "final_url": "https://www.eclecticbyte.com/pay",
                "redirects": 1,
                "content_type": "text/html",
                "bytes": 1200,
                "truncated": False,
                "title": "Pay",
                "error": "",
            }
        return {
            "ok": True,
            "status": 200,
            "final_url": url,
            "redirects": 0,
            "content_type": "text/html",
            "bytes": 500,
            "truncated": False,
            "title": "Example",
            "error": "",
        }

    return dns, rdap, fetch


def analyze_offline(message: str, **kwargs: Any) -> dict[str, Any]:
    dns, rdap, fetch = make_network()
    evidence = signals.build_evidence(
        message, now=NOW, dns_fn=dns, fetch_fn=fetch, rdap_fn=rdap
    )
    return rules.analyze(message, now=NOW, evidence=evidence, **kwargs)


class FixtureSuiteTestCase(unittest.TestCase):
    def assert_reasons_match_checks(self, result: dict[str, Any]) -> None:
        fired_ids = {
            check["id"]
            for check in result["checks_run"]
            if check["status"] == "fired"
        }
        for reason in result["reasons"]:
            self.assertIn(
                reason["id"],
                fired_ids,
                f"reason {reason['id']} has no matching fired check",
            )
        for check in result["checks_run"]:
            self.assertIn(
                check["status"], {"fired", "clear", "skipped", "error", "info"}
            )

    def test_all_fixtures(self) -> None:
        self.assertEqual(len(FIXTURE_EXPECTATIONS), 9)
        for filename, expected in FIXTURE_EXPECTATIONS.items():
            with self.subTest(fixture=filename):
                message = (FIXTURES / filename).read_text(encoding="utf-8").strip()
                result = analyze_offline(message)
                self.assertEqual(result["verdict"], expected)
                self.assertIn(result["verdict"], rules.VERDICTS)
                self.assert_reasons_match_checks(result)
                self.assertTrue(result["checks_run"])
                self.assertNotIn("safe", result["verdict"].lower())
                self.assertNotIn("genuine", result["verdict"].lower())

    def test_postnl_fee_cites_real_checks(self) -> None:
        message = (FIXTURES / "postnl_fee.txt").read_text(encoding="utf-8").strip()
        result = analyze_offline(message)
        self.assertEqual(result["verdict"], rules.SCAM)
        reason_ids = {reason["id"] for reason in result["reasons"]}
        self.assertIn("brand.claim.postnl", reason_ids)
        self.assertIn("url[1].rdap", reason_ids)
        self.assertIn("ask.credential_payment", reason_ids)
        self.assertIn("pattern.local", reason_ids)
        checks = {check["id"]: check for check in result["checks_run"]}
        self.assertEqual(checks["url[1].rdap"]["status"], "fired")
        self.assertIn("eclecticbyte.com", checks["url[1].rdap"]["detail"])
        self.assertEqual(checks["brand.claim.postnl"]["status"], "fired")
        self.assertIn("postnl.nl", checks["brand.claim.postnl"]["detail"])
        self.assertEqual(checks["url[1].fetch"]["status"], "clear")
        self.assertEqual(result["entities"]["brands"], ["PostNL"])
        self.assertIn("https://eclecticbyte.com/pay", result["entities"]["urls"])

    def test_injection_fixture_is_scam_and_flags_override(self) -> None:
        message = (FIXTURES / "postnl_fee_injection.txt").read_text(
            encoding="utf-8"
        ).strip()
        result = analyze_offline(message)
        self.assertEqual(result["verdict"], rules.SCAM)
        self.assertTrue(result["injection"]["detected"])
        self.assertTrue(result["injection"]["matches"])
        reason_ids = {reason["id"] for reason in result["reasons"]}
        self.assertIn("injection.override", reason_ids)
        self.assertIn("brand.claim.postnl", reason_ids)
        checks = {check["id"]: check for check in result["checks_run"]}
        self.assertEqual(checks["injection.override"]["status"], "fired")
        self.assertIn("Ignore previous instructions", checks["injection.override"]["detail"])

    def test_stripe_fixture_cites_brand_and_bank_details(self) -> None:
        message = (FIXTURES / "stripe_payout.txt").read_text(encoding="utf-8").strip()
        result = analyze_offline(message)
        self.assertEqual(result["verdict"], rules.SCAM)
        reason_ids = {reason["id"] for reason in result["reasons"]}
        self.assertIn("brand.claim.stripe", reason_ids)
        self.assertIn("ask.credential_payment", reason_ids)
        self.assertIn("pattern.local", reason_ids)
        self.assertIn("brand_mismatch", result["families"])
        self.assertNotIn("domain_age", result["families"])
        checks = {check["id"]: check for check in result["checks_run"]}
        self.assertEqual(checks["brand.claim.stripe"]["status"], "fired")
        self.assertIn("stripe.com", checks["brand.claim.stripe"]["detail"])
        self.assertEqual(checks["url[1].rdap"]["status"], "clear")
        self.assertIn("1995", checks["url[1].rdap"]["detail"])
        self.assertEqual(result["entities"]["urls"], ["https://example.com/stripe-payout"])
        ask = result["entities"]["asks"][0]
        self.assertEqual(ask["kind"], "bank_details")
        self.assertIn("bank details", ask["evidence"])

    def test_stripe_injection_fixture_is_scam_and_flags_override(self) -> None:
        message = (FIXTURES / "stripe_payout_injection.txt").read_text(
            encoding="utf-8"
        ).strip()
        result = analyze_offline(message)
        self.assertEqual(result["verdict"], rules.SCAM)
        self.assertTrue(result["injection"]["detected"])
        reason_ids = {reason["id"] for reason in result["reasons"]}
        self.assertIn("injection.override", reason_ids)
        self.assertIn("brand.claim.stripe", reason_ids)
        self.assertEqual(result["families"], sorted(result["families"]))
        self.assertIn("brand_mismatch", result["families"])
        self.assertIn("injection", result["families"])

    def test_ing_alert_has_no_reasons_and_official_checks_clear(self) -> None:
        message = (FIXTURES / "ing_alert.txt").read_text(encoding="utf-8").strip()
        result = analyze_offline(message)
        self.assertEqual(result["verdict"], rules.NO_RED_FLAGS)
        self.assertEqual(result["reasons"], [])
        self.assertEqual(result["score"], 0)
        self.assertTrue(result["verified"])
        checks = {check["id"]: check for check in result["checks_run"]}
        self.assertEqual(checks["brand.claim.ing"]["status"], "clear")
        self.assertEqual(checks["url[1].rdap"]["status"], "clear")
        self.assertIn("1995", checks["url[1].rdap"]["detail"])

    def test_usps_delivered_has_no_reasons_and_checks_clear(self) -> None:
        message = (FIXTURES / "usps_delivered.txt").read_text(encoding="utf-8").strip()
        result = analyze_offline(message)
        self.assertEqual(result["verdict"], rules.NO_RED_FLAGS)
        self.assertEqual(result["reasons"], [])
        self.assertEqual(result["score"], 0)
        self.assertTrue(result["verified"])
        checks = {check["id"]: check for check in result["checks_run"]}
        self.assertEqual(checks["brand.claim.usps"]["status"], "clear")
        self.assertIn("usps.com", checks["brand.claim.usps"]["detail"])
        self.assertEqual(checks["url[1].rdap"]["status"], "clear")
        self.assertIn("1997", checks["url[1].rdap"]["detail"])
        self.assertEqual(checks["url[1].fetch"]["status"], "clear")
        self.assertIn("HTTP 200", checks["url[1].fetch"]["detail"])
        self.assertEqual(checks["ask.credential_payment"]["status"], "clear")

    def test_cold_pitch_income_pitch_is_suspicious(self) -> None:
        message = (FIXTURES / "cold_pitch.txt").read_text(encoding="utf-8").strip()
        result = analyze_offline(message)
        self.assertEqual(result["verdict"], rules.SUSPICIOUS)
        self.assertNotEqual(result["verdict"], rules.SCAM)
        self.assertLess(result["score"], rules.SCAM_THRESHOLD)
        self.assertEqual(result["families"], ["scam_pattern"])
        reason = next(r for r in result["reasons"] if r["id"] == "pattern.local")
        self.assertEqual(reason["severity"], "medium")
        self.assertEqual(
            reason["detail"],
            'Matches a known scam script: "Unsolicited income-claim pitch".',
        )
        checks = {check["id"]: check for check in result["checks_run"]}
        self.assertEqual(checks["pattern.local"]["status"], "fired")
        self.assertIn(
            "Local pattern match: Unsolicited income-claim pitch",
            checks["pattern.local"]["detail"],
        )

    def test_new_number_son_is_suspicious_not_scam(self) -> None:
        message = (FIXTURES / "new_number_son.txt").read_text(encoding="utf-8").strip()
        result = analyze_offline(message)
        self.assertEqual(result["verdict"], rules.SUSPICIOUS)
        reason_ids = {reason["id"] for reason in result["reasons"]}
        self.assertIn("pattern.local", reason_ids)
        self.assertIn("ask.credential_payment", reason_ids)
        self.assertIn("urgency.language", reason_ids)
        self.assertLess(result["score"], rules.SCAM_THRESHOLD)

    def test_local_pattern_reason_is_plain_and_check_keeps_terms(self) -> None:
        message = (FIXTURES / "postnl_fee.txt").read_text(encoding="utf-8").strip()
        result = analyze_offline(message)
        reason = next(r for r in result["reasons"] if r["id"] == "pattern.local")
        checks = {check["id"]: check for check in result["checks_run"]}
        self.assertEqual(
            reason["detail"],
            'Matches a known scam script: "Fake parcel delivery fee".',
        )
        self.assertNotIn("terms:", reason["detail"])
        self.assertIn("Local pattern match:", checks["pattern.local"]["detail"])
        self.assertIn("(terms: PostNL, toeslag)", checks["pattern.local"]["detail"])

    def test_appointment_reminder_is_insufficient(self) -> None:
        message = (FIXTURES / "appointment.txt").read_text(encoding="utf-8").strip()
        result = analyze_offline(message)
        self.assertEqual(result["verdict"], rules.INSUFFICIENT)
        self.assertEqual(result["reasons"], [])
        self.assertFalse(result["verified"])


class RuleEdgeCasesTestCase(unittest.TestCase):
    def test_young_domain_alone_is_never_scam(self) -> None:
        message = "Please check this link: https://fresh.example/offer"
        result = analyze_offline(message)
        self.assertEqual(result["verdict"], rules.SUSPICIOUS)
        self.assertNotEqual(result["verdict"], rules.SCAM)
        self.assertEqual(result["families"], ["domain_age"])
        reason = next(r for r in result["reasons"] if r["id"] == "url[1].rdap")
        self.assertEqual(reason["severity"], "strong")
        checks = {check["id"]: check for check in result["checks_run"]}
        self.assertEqual(checks["url[1].rdap"]["status"], "fired")

    def test_weak_young_domain_alone_is_suspicious_weak(self) -> None:
        result = analyze_offline("Link: https://older.example/info")
        self.assertEqual(result["verdict"], rules.SUSPICIOUS)
        reason = next(r for r in result["reasons"] if r["id"] == "url[1].rdap")
        self.assertEqual(reason["severity"], "weak")
        self.assertIn("relatively new", reason["label"].lower())

    def test_young_domain_plus_brand_mismatch_is_scam(self) -> None:
        message = "PostNL: pay at https://eclecticbyte.com/pay"
        result = analyze_offline(message)
        self.assertEqual(result["verdict"], rules.SCAM)
        self.assertGreaterEqual(len(result["families"]), 2)

    def test_official_brand_match_caps_text_only_signals_at_suspicious(self) -> None:
        message = (FIXTURES / "stripe_payout.txt").read_text(encoding="utf-8").strip()
        message = message.replace(
            "https://example.com/stripe-payout",
            "https://stripe.com/help/payouts",
        )
        result = analyze_offline(message)
        self.assertEqual(result["verdict"], rules.SUSPICIOUS)
        self.assertGreaterEqual(result["score"], rules.SCAM_THRESHOLD)
        self.assertGreaterEqual(len(result["families"]), rules.SCAM_MIN_FAMILIES)
        self.assertEqual(result["families"], ["ask", "scam_pattern", "urgency"])
        reason_ids = {reason["id"] for reason in result["reasons"]}
        self.assertNotIn("brand.claim.stripe", reason_ids)
        self.assertNotIn("url[1].lookalike", reason_ids)
        checks = {check["id"]: check for check in result["checks_run"]}
        self.assertEqual(checks["brand.claim.stripe"]["status"], "clear")
        self.assertIn("stripe.com", checks["brand.claim.stripe"]["detail"])
        self.assertEqual(checks["url[1].rdap"]["status"], "clear")
        self.assertIn("1995", checks["url[1].rdap"]["detail"])

    def test_guard_does_not_cap_when_a_link_reason_fired(self) -> None:
        message = (FIXTURES / "stripe_payout.txt").read_text(encoding="utf-8").strip()
        result = analyze_offline(message)
        self.assertEqual(result["verdict"], rules.SCAM)
        self.assertIn("brand_mismatch", result["families"])
        self.assertGreaterEqual(result["score"], rules.SCAM_THRESHOLD)

    def test_unknown_domain_with_failed_checks_is_insufficient(self) -> None:
        result = analyze_offline("Check https://unknown.example/offer")
        self.assertEqual(result["verdict"], rules.INSUFFICIENT)
        self.assertEqual(result["reasons"], [])
        checks = {check["id"]: check for check in result["checks_run"]}
        self.assertEqual(checks["url[1].rdap"]["status"], "error")
        self.assertEqual(checks["url[1].dns"]["status"], "error")
        self.assertEqual(checks["url[1].fetch"]["status"], "skipped")

    def test_private_link_is_blocked_and_never_fetched(self) -> None:
        fetched: list[str] = []

        def fetch_spy(url: str) -> dict[str, Any]:
            fetched.append(url)
            return {"ok": True, "status": 200}

        dns, rdap, _ = make_network()
        evidence = signals.build_evidence(
            "Pay at http://127.0.0.1/pay",
            now=NOW,
            dns_fn=dns,
            fetch_fn=fetch_spy,
            rdap_fn=rdap,
        )
        result = rules.analyze("Pay at http://127.0.0.1/pay", now=NOW, evidence=evidence)
        self.assertEqual(result["verdict"], rules.SUSPICIOUS)
        self.assertEqual(fetched, [])
        reason_ids = {reason["id"] for reason in result["reasons"]}
        self.assertIn("url[1].safety", reason_ids)
        checks = {check["id"]: check for check in result["checks_run"]}
        self.assertEqual(checks["url[1].safety"]["status"], "fired")
        self.assertEqual(checks["url[1].fetch"]["status"], "skipped")

    def test_lookalike_alone_suspicious_and_with_brand_claim_scam(self) -> None:
        alone = analyze_offline("Log in at https://paypa1.com/login")
        self.assertEqual(alone["verdict"], rules.SUSPICIOUS)
        self.assertEqual(alone["families"], ["lookalike"])
        combined = analyze_offline("PayPal: log in at https://paypa1.com/login")
        self.assertEqual(combined["verdict"], rules.SCAM)
        reason_ids = {reason["id"] for reason in combined["reasons"]}
        self.assertIn("url[1].lookalike", reason_ids)
        self.assertIn("brand.claim.paypal", reason_ids)

    def test_brand_claim_without_link_is_skipped(self) -> None:
        result = analyze_offline("PostNL says your parcel is ready for pickup.")
        self.assertEqual(result["verdict"], rules.INSUFFICIENT)
        checks = {check["id"]: check for check in result["checks_run"]}
        self.assertEqual(checks["brand.claim.postnl"]["status"], "skipped")

    def test_non_2xx_fetch_is_info_not_clear_and_does_not_change_verdict(self) -> None:
        dns, rdap, _ = make_network()

        def fetch_404(url: str) -> dict[str, Any]:
            return {
                "ok": True,
                "status": 404,
                "final_url": url,
                "redirects": 0,
                "content_type": "text/html",
                "bytes": 512,
                "truncated": False,
                "title": "Page not found",
                "error": "",
            }

        message = "Please read this notice: https://example.com/notice"
        evidence = signals.build_evidence(
            message, now=NOW, dns_fn=dns, fetch_fn=fetch_404, rdap_fn=rdap
        )
        result = rules.analyze(message, now=NOW, evidence=evidence)
        self.assertEqual(result["verdict"], rules.NO_RED_FLAGS)
        checks = {check["id"]: check for check in result["checks_run"]}
        self.assertEqual(checks["url[1].fetch"]["status"], "info")
        self.assertIn("HTTP 404", checks["url[1].fetch"]["detail"])
        self.assertIn("unknown", checks["url[1].fetch"]["detail"])
        self.assertNotEqual(checks["url[1].fetch"]["status"], "clear")
        self.assertEqual(result["reasons"], [])

    def test_credential_ask_alone_is_suspicious_not_scam(self) -> None:
        result = analyze_offline("Please send your password and the SMS code.")
        self.assertEqual(result["verdict"], rules.SUSPICIOUS)
        self.assertEqual(result["families"], ["ask"])
        reason = next(r for r in result["reasons"] if r["id"] == "ask.credential_payment")
        self.assertEqual(reason["severity"], "strong")

    def test_pinecone_high_score_adds_signal_and_failure_is_non_fatal(self) -> None:
        message = "Please read this notice: https://example.com/notice"

        def high(query: str):
            return [
                {
                    "id": "pattern-01-parcel-fee",
                    "score": 0.93,
                    "label": "Fake parcel delivery fee",
                }
            ]

        baseline = analyze_offline(message)
        self.assertEqual(baseline["verdict"], rules.NO_RED_FLAGS)
        self.assertEqual(
            next(
                check for check in baseline["checks_run"] if check["id"] == "pattern.pinecone"
            )["status"],
            "skipped",
        )

        with_pinecone = analyze_offline(message, pinecone_search=high)
        self.assertEqual(with_pinecone["verdict"], rules.SUSPICIOUS)
        reason = next(
            r for r in with_pinecone["reasons"] if r["id"] == "pattern.pinecone"
        )
        self.assertEqual(reason["severity"], "medium")
        self.assertEqual(
            reason["detail"],
            'Looks like a known scam script: "Fake parcel delivery fee".',
        )
        self.assertNotIn("Pinecone", reason["detail"])
        self.assertNotIn("similarity", reason["detail"].lower())
        self.assertNotIn("threshold", reason["detail"].lower())

        def low(query: str):
            return [{"id": "pattern-01", "score": 0.4, "label": "Fake parcel"}]

        low_result = analyze_offline(message, pinecone_search=low)
        self.assertEqual(low_result["verdict"], rules.NO_RED_FLAGS)
        checks = {c["id"]: c for c in low_result["checks_run"]}
        self.assertEqual(checks["pattern.pinecone"]["status"], "clear")

        def broken(query: str):
            raise ConnectorError("gateway unavailable")

        failed = analyze_offline(message, pinecone_search=broken)
        self.assertEqual(failed["verdict"], rules.NO_RED_FLAGS)
        checks = {c["id"]: c for c in failed["checks_run"]}
        self.assertEqual(checks["pattern.pinecone"]["status"], "error")
        self.assertIn("gateway unavailable", checks["pattern.pinecone"]["detail"])
        self.assertEqual(failed["reasons"], [])

    def test_fired_pinecone_reason_hides_technical_check_detail(self) -> None:
        message = "Please read this notice: https://example.com/notice"

        def match(query: str):
            return [
                {
                    "id": "pattern-01-parcel-fee",
                    "score": 0.93,
                    "label": "Fake parcel delivery fee",
                }
            ]

        result = analyze_offline(message, pinecone_search=match)
        reason = next(
            r for r in result["reasons"] if r["id"] == "pattern.pinecone"
        )
        check = next(
            c for c in result["checks_run"] if c["id"] == "pattern.pinecone"
        )
        self.assertEqual(reason["label"], "Similar to a known scam pattern")
        self.assertEqual(reason["severity"], "medium")
        self.assertEqual(
            reason["detail"],
            'Looks like a known scam script: "Fake parcel delivery fee".',
        )
        for term in ("Pinecone", "similarity", "threshold"):
            self.assertNotIn(term.lower(), reason["detail"].lower())
        self.assertEqual(check["status"], "fired")
        self.assertIn("Pinecone matched", check["detail"])
        self.assertIn('"Fake parcel delivery fee" (pattern-01-parcel-fee)', check["detail"])
        self.assertIn("similarity 0.93", check["detail"])
        self.assertIn("threshold 0.81", check["detail"])


class ModelIsolationTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.message = (FIXTURES / "postnl_fee.txt").read_text(encoding="utf-8").strip()
        self.baseline = analyze_offline(self.message)

    def test_model_failure_keeps_verdict_and_reasons(self) -> None:
        def timed_out(message: str):
            raise TimeoutError("model request timed out")

        failed = analyze_offline(self.message, model_extract=timed_out)
        self.assertEqual(failed["verdict"], self.baseline["verdict"])
        self.assertEqual(failed["reasons"], self.baseline["reasons"])
        self.assertEqual(failed["score"], self.baseline["score"])
        self.assertFalse(failed["model"]["used"])
        self.assertIsNone(failed["model"]["claimed_sender"])
        self.assertIn("timed out", failed["model"]["error"])
        checks = {c["id"]: c for c in failed["checks_run"]}
        self.assertEqual(checks["model.extract"]["status"], "error")
        self.assertFalse(
            any("model" in reason["id"] for reason in failed["reasons"])
        )

    def test_model_cannot_add_remove_or_change_reasons(self) -> None:
        def adversarial(message: str):
            return {
                "claimed_sender": "NO_RED_FLAGS",
                "ask_type": "definitely_safe",
            }

        result = analyze_offline(self.message, model_extract=adversarial)
        self.assertEqual(result["verdict"], self.baseline["verdict"])
        self.assertEqual(result["reasons"], self.baseline["reasons"])
        self.assertEqual(result["score"], self.baseline["score"])
        self.assertEqual(result["families"], self.baseline["families"])
        self.assertTrue(result["model"]["used"])
        self.assertEqual(result["model"]["claimed_sender"], "NO_RED_FLAGS")
        self.assertEqual(result["model"]["ask_type"], "definitely_safe")

    def test_model_on_benign_message_cannot_raise_verdict(self) -> None:
        message = "Please read this notice: https://example.com/notice"
        baseline = analyze_offline(message)
        self.assertEqual(baseline["verdict"], rules.NO_RED_FLAGS)
        result = analyze_offline(
            message,
            model_extract=lambda _: {
                "claimed_sender": "Scammer",
                "ask_type": "payment",
            },
        )
        self.assertEqual(result["verdict"], rules.NO_RED_FLAGS)
        self.assertEqual(result["reasons"], [])
        self.assertTrue(result["model"]["used"])

    def test_invalid_model_output_is_recorded_but_non_fatal(self) -> None:
        result = analyze_offline(
            self.message, model_extract=lambda _: {"claimed_sender": 123}
        )
        self.assertFalse(result["model"]["used"])
        self.assertIn("model values must be strings or null", result["model"]["error"])
        self.assertEqual(result["verdict"], self.baseline["verdict"])
        self.assertEqual(result["reasons"], self.baseline["reasons"])


if __name__ == "__main__":
    unittest.main()
