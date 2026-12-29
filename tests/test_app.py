"""HTTP, delivery, rate-limit, and persistence tests for the service."""

from __future__ import annotations

import copy
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest import mock

import app
import config
import rules
from connectors import ConnectorError
from ratelimit import RateLimiter
from store import CaseStore


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class FakeGateway:
    def __init__(
        self,
        *,
        fail_audio: bool = False,
        fail_box: bool = False,
        pinecone_matches=None,
    ) -> None:
        self.fail_audio = fail_audio
        self.fail_box = fail_box
        self.pinecone_matches = pinecone_matches
        self.box_calls: list[dict] = []
        self.tts_calls: list[str] = []
        self.pinecone_calls: list[str] = []

    def deepgram_tts(self, text: str) -> bytes:
        if self.fail_audio:
            raise ConnectorError("deepgram down")
        self.tts_calls.append(text)
        return b"ID3" + b"\x00" * 64

    def box_archive_case(self, case: dict) -> str:
        if self.fail_box:
            raise ConnectorError("box down")
        self.box_calls.append(copy.deepcopy(case))
        return "file-777"

    def pinecone_search_text(self, query: str, top_k: int = 3):
        self.pinecone_calls.append(query)
        if isinstance(self.pinecone_matches, Exception):
            raise self.pinecone_matches
        return list(self.pinecone_matches or [])


class AppTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.store = CaseStore(root / "cases.sqlite3")
        self.store.init()
        self.audio_dir = root / "audio"
        self.audio_dir.mkdir()
        self.opener = urllib.request.build_opener(NoRedirect())
        self.ctx = self.make_context()

    def make_context(self, **kwargs) -> app.AppContext:
        options = {
            "pinecone_enabled": False,
            "model_enabled": False,
            "delivery_enabled": False,
            "rate_limiter": RateLimiter(100, 60),
        }
        options.update(kwargs)
        return app.AppContext(self.store, self.audio_dir, **options)

    def start_server(self) -> None:
        self.server = app.create_server("127.0.0.1", 0, self.ctx)
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()
        host, port = self.server.server_address[:2]
        self.base_url = f"http://{host}:{port}"

    def stop_server(self) -> None:
        if getattr(self, "server", None) is None:
            return
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.server = None

    def use_context(self, ctx: app.AppContext) -> None:
        self.stop_server()
        self.ctx = ctx
        self.start_server()

    def tearDown(self) -> None:
        self.stop_server()
        self.tmp.cleanup()

    def request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        request = urllib.request.Request(
            self.base_url + path,
            data=body,
            headers=headers or {},
            method=method,
        )
        try:
            response = self.opener.open(request, timeout=10)
            with response:
                return response.status, dict(response.headers), response.read()
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, dict(exc.headers), exc.read()

    def post_json(
        self, payload: object, headers: dict[str, str] | None = None
    ) -> tuple[int, dict[str, str], dict]:
        request_headers = {"Content-Type": "application/json"}
        request_headers.update(headers or {})
        status, response_headers, body = self.request(
            "POST",
            "/api/v1/check",
            json.dumps(payload).encode("utf-8"),
            request_headers,
        )
        return status, response_headers, json.loads(body.decode("utf-8"))

    def test_index_renders_form(self) -> None:
        self.start_server()
        status, headers, body = self.request("GET", "/")
        html = body.decode("utf-8")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers["Content-Type"])
        self.assertIn("<form", html)
        self.assertIn('name="message"', html)
        self.assertIn("NO_RED_FLAGS", html)
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])

    def test_api_check_round_trip(self) -> None:
        self.start_server()
        message = "Your parcel is held. Pay here: https://example.com/pay"
        status, headers, case = self.post_json({"message": message})
        self.assertEqual(status, 201)
        self.assertIn("application/json", headers["Content-Type"])
        self.assertEqual(headers["Location"], f"/api/v1/cases/{case['id']}")
        self.assertEqual(case["message"], message)
        self.assertIn(case["verdict"], rules.VERDICTS)
        self.assertEqual(case["delivery"]["box"]["status"], "pending")

        status, _, raw = self.request("GET", f"/api/v1/cases/{case['id']}")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw.decode("utf-8")), case)

    def test_form_check_redirects_to_escaped_case_page(self) -> None:
        self.start_server()
        message = "<script>alert('x')</script> urgent request"
        body = urllib.parse.urlencode({"message": message}).encode("utf-8")
        status, headers, _ = self.request(
            "POST",
            "/check",
            body,
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(status, 303)
        location = headers["Location"]
        self.assertTrue(location.startswith("/case/"))

        page_status, _, page_body = self.request("GET", location)
        html = page_body.decode("utf-8")
        self.assertEqual(page_status, 200)
        self.assertNotIn("<script>alert", html)
        self.assertIn("&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;", html)
        self.assertIn(location.rsplit("/", 1)[-1], html)

    def test_invalid_api_requests(self) -> None:
        self.start_server()
        cases = [
            ({}, 400),
            ({"message": ""}, 400),
            ({"message": "   "}, 400),
            ({"message": 123}, 400),
            ({"message": "x" * (config.MAX_MESSAGE_CHARS + 1)}, 413),
        ]
        for payload, expected in cases:
            with self.subTest(payload=list(payload)):
                status, _, body = self.post_json(payload)
                self.assertEqual(status, expected)
                self.assertIn("error", body)

        status, _, body = self.request(
            "POST", "/api/v1/check", b"{not json", {"Content-Type": "application/json"}
        )
        self.assertEqual(status, 400)
        self.assertIn("error", json.loads(body))

        status, _, body = self.request(
            "POST",
            "/api/v1/check",
            b"message=hi",
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(status, 400)
        self.assertIn("error", json.loads(body))

    def test_unknown_cases_and_routes(self) -> None:
        self.start_server()
        status, _, body = self.request("GET", "/api/v1/cases/deadbeef")
        self.assertEqual(status, 404)
        self.assertEqual(json.loads(body), {"error": "case not found"})
        status, _, _ = self.request("GET", "/case/deadbeef")
        self.assertEqual(status, 404)
        status, _, _ = self.request("GET", "/nope")
        self.assertEqual(status, 404)

    def test_audio_missing_is_non_fatal_and_range_requests(self) -> None:
        self.start_server()
        status, _, case = self.post_json({"message": "hello"})
        self.assertEqual(status, 201)
        audio_url = f"/case/{case['id']}/audio.mp3"
        status, _, body = self.request("GET", audio_url)
        self.assertEqual(status, 404)
        self.assertIn(b"not available", body)

        status, _, page = self.request("GET", f"/case/{case['id']}")
        self.assertEqual(status, 200)
        self.assertIn(b"Audio has not been generated yet", page)

        self.ctx.audio_dir.mkdir(parents=True, exist_ok=True)
        audio_bytes = b"ID3" + bytes(range(256)) * 4
        self.ctx.audio_path(case["id"]).write_bytes(audio_bytes)

        status, headers, body = self.request("GET", audio_url)
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "audio/mpeg")
        self.assertEqual(headers["Accept-Ranges"], "bytes")
        self.assertEqual(body, audio_bytes)

        status, headers, body = self.request(
            "GET", audio_url, headers={"Range": "bytes=3-10"}
        )
        self.assertEqual(status, 206)
        self.assertEqual(headers["Content-Range"], f"bytes 3-10/{len(audio_bytes)}")
        self.assertEqual(body, audio_bytes[3:11])

        status, headers, _ = self.request(
            "GET", audio_url, headers={"Range": "bytes=999999-"}
        )
        self.assertEqual(status, 416)
        self.assertEqual(headers["Content-Range"], f"bytes */{len(audio_bytes)}")

        status, _, page = self.request("GET", f"/case/{case['id']}")
        self.assertEqual(status, 200)
        self.assertIn(b"<audio controls", page)

    def test_cases_list_omits_message_text(self) -> None:
        self.start_server()
        _, _, case = self.post_json({"message": "private first message"})
        status, _, body = self.request("GET", "/cases")
        html = body.decode("utf-8")
        self.assertEqual(status, 200)
        self.assertNotIn("private first message", html)
        self.assertIn(case["id"], html)
        self.assertIn(f"/case/{case['id']}", html)
        self.assertIn("INSUFFICIENT", html)
        status, _, case_page = self.request("GET", f"/case/{case['id']}")
        self.assertEqual(status, 200)
        self.assertIn(b"private first message", case_page)

    def test_delivery_success_records_statuses_and_serves_audio(self) -> None:
        gateway = FakeGateway()
        self.use_context(
            self.make_context(
                gateway=gateway,
                delivery_enabled=True,
                pinecone_enabled=False,
                model_enabled=False,
            )
        )
        status, _, case = self.post_json(
            {"message": "Please review the attached meeting notes."}
        )
        self.assertEqual(status, 201)
        self.assertEqual(case["delivery"]["box"]["status"], "archived")
        self.assertEqual(case["delivery"]["box"]["file_id"], "file-777")
        self.assertEqual(case["delivery"]["audio"]["status"], "ready")
        self.assertEqual(case["delivery"]["audio"]["error"], "")

        audio_path = self.ctx.audio_path(case["id"])
        self.assertTrue(audio_path.is_file())
        self.assertEqual(audio_path.read_bytes(), b"ID3" + b"\x00" * 64)
        self.assertEqual(len(gateway.tts_calls), 1)
        self.assertIn("Second Opinion verdict: insufficient.", gateway.tts_calls[0])
        self.assertIn("Advice:", gateway.tts_calls[0])

        self.assertEqual(len(gateway.box_calls), 1)
        archived = gateway.box_calls[0]
        self.assertEqual(archived["id"], case["id"])
        self.assertEqual(archived["verdict"], case["verdict"])
        self.assertEqual(archived["delivery"]["box"]["status"], "archived")
        self.assertEqual(archived["delivery"]["audio"]["status"], "ready")

        status, headers, body = self.request("GET", f"/case/{case['id']}/audio.mp3")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "audio/mpeg")
        self.assertEqual(body, b"ID3" + b"\x00" * 64)

        status, _, page_body = self.request("GET", f"/case/{case['id']}")
        page = page_body.decode("utf-8")
        self.assertEqual(status, 200)
        self.assertIn("Archived to Box", page)
        self.assertIn("file-777", page)
        self.assertIn("<audio controls", page)

    def test_delivery_failures_are_non_fatal_and_visible(self) -> None:
        gateway = FakeGateway(fail_audio=True, fail_box=True)
        self.use_context(
            self.make_context(
                gateway=gateway,
                delivery_enabled=True,
                pinecone_enabled=False,
                model_enabled=False,
            )
        )
        status, _, case = self.post_json({"message": "hello delivery failure"})
        self.assertEqual(status, 201)
        self.assertIn(case["verdict"], rules.VERDICTS)
        self.assertEqual(case["delivery"]["box"]["status"], "failed")
        self.assertIn("box down", case["delivery"]["box"]["error"])
        self.assertEqual(case["delivery"]["audio"]["status"], "failed")
        self.assertIn("deepgram down", case["delivery"]["audio"]["error"])
        self.assertFalse(self.ctx.audio_path(case["id"]).exists())

        status, _, _ = self.request("GET", f"/case/{case['id']}/audio.mp3")
        self.assertEqual(status, 404)

        status, _, page_body = self.request("GET", f"/case/{case['id']}")
        page = page_body.decode("utf-8")
        self.assertEqual(status, 200)
        self.assertIn("Box archive failed", page)
        self.assertIn("box down", page)
        self.assertIn("Audio is unavailable", page)
        self.assertIn("deepgram down", page)

    def test_model_failure_does_not_change_verdict(self) -> None:
        self.use_context(
            self.make_context(
                model_enabled=True,
                delivery_enabled=False,
                pinecone_enabled=False,
            )
        )
        with mock.patch.object(
            app.model, "extract_claim", side_effect=TimeoutError("model timed out")
        ):
            status, _, case = self.post_json({"message": "hello model failure"})
        self.assertEqual(status, 201)
        self.assertIn(case["verdict"], rules.VERDICTS)
        self.assertFalse(case["model"]["used"])
        self.assertIn("timed out", case["model"]["error"])
        checks = {check["id"]: check for check in case["checks_run"]}
        self.assertEqual(checks["model.extract"]["status"], "error")
        self.assertFalse(
            any("model" in reason["id"] for reason in case["reasons"])
        )

    def test_rate_limit_per_ip_on_post_routes(self) -> None:
        now = [0.0]
        limiter = RateLimiter(2, 60, clock=lambda: now[0])
        self.use_context(self.make_context(rate_limiter=limiter))
        ip_a = {"Fly-Client-IP": "203.0.113.5"}
        ip_b = {"Fly-Client-IP": "198.51.100.7"}

        for _ in range(2):
            status, _, _ = self.post_json({"message": "rate test"}, headers=ip_a)
            self.assertEqual(status, 201)

        status, headers, body = self.post_json({"message": "rate test"}, headers=ip_a)
        self.assertEqual(status, 429)
        self.assertIn("Retry-After", headers)
        self.assertIn("rate limit", body["error"])
        self.assertEqual(len(self.store.list_recent(10)), 2)

        form_body = urllib.parse.urlencode({"message": "form"}).encode()
        status, headers, _ = self.request(
            "POST",
            "/check",
            form_body,
            {"Content-Type": "application/x-www-form-urlencoded", **ip_a},
        )
        self.assertEqual(status, 429)
        self.assertIn("Retry-After", headers)

        status, _, _ = self.post_json({"message": "other ip"}, headers=ip_b)
        self.assertEqual(status, 201)

        now[0] = 61.0
        status, _, _ = self.post_json({"message": "after window"}, headers=ip_a)
        self.assertEqual(status, 201)


class StoreTestCase(unittest.TestCase):
    def test_save_get_update_and_list(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = CaseStore(Path(tmp) / "nested" / "cases.sqlite3")
            store.init()
            case = {
                "id": "abc123",
                "created_at": "2026-12-29T12:00:00Z",
                "verdict": rules.INSUFFICIENT,
                "message": "hello",
                "summary": "s",
                "delivery": {"box": {"status": "pending"}},
            }
            store.save(case)
            self.assertEqual(store.get("abc123"), case)
            self.assertIsNone(store.get("missing"))

            updated = store.update("abc123", verdict=rules.SCAM)
            self.assertEqual(updated["verdict"], rules.SCAM)
            self.assertEqual(store.get("abc123")["verdict"], rules.SCAM)
            self.assertIsNone(store.update("missing", verdict=rules.SCAM))

            recent = store.list_recent(10)
            self.assertEqual(len(recent), 1)
            self.assertEqual(recent[0]["id"], "abc123")
            self.assertEqual(recent[0]["verdict"], rules.SCAM)


if __name__ == "__main__":
    unittest.main()
