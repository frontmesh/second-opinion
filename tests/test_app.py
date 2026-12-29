"""HTTP and persistence tests for the Second Opinion service."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import app
import config
import rules
from store import CaseStore


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class AppTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.store = CaseStore(root / "cases.sqlite3")
        self.store.init()
        self.audio_dir = root / "audio"
        self.audio_dir.mkdir()
        self.ctx = app.AppContext(self.store, self.audio_dir)
        self.server = app.create_server("127.0.0.1", 0, self.ctx)
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()
        host, port = self.server.server_address[:2]
        self.base_url = f"http://{host}:{port}"
        self.opener = urllib.request.build_opener(NoRedirect())

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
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

    def post_json(self, payload: object) -> tuple[int, dict[str, str], dict]:
        status, headers, body = self.request(
            "POST",
            "/api/v1/check",
            json.dumps(payload).encode("utf-8"),
            {"Content-Type": "application/json"},
        )
        return status, headers, json.loads(body.decode("utf-8"))

    def test_index_renders_form(self) -> None:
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
            "POST", "/api/v1/check", b"message=hi",
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(status, 400)
        self.assertIn("error", json.loads(body))

    def test_unknown_cases_and_routes(self) -> None:
        status, _, body = self.request("GET", "/api/v1/cases/deadbeef")
        self.assertEqual(status, 404)
        self.assertEqual(json.loads(body), {"error": "case not found"})
        status, _, _ = self.request("GET", "/case/deadbeef")
        self.assertEqual(status, 404)
        status, _, _ = self.request("GET", "/nope")
        self.assertEqual(status, 404)

    def test_audio_missing_is_non_fatal(self) -> None:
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

    def test_cases_list(self) -> None:
        self.post_json({"message": "first message"})
        status, _, body = self.request("GET", "/cases")
        html = body.decode("utf-8")
        self.assertEqual(status, 200)
        self.assertIn("first message", html)
        self.assertIn("/case/", html)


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
