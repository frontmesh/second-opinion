"""Tests for the Fly Sprites gateway client against a local fake gateway."""

from __future__ import annotations

import json
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

import connectors
from connectors import ConnectorError, GatewayClient


class FakeGateway:
    def __init__(self) -> None:
        self.routes: dict[tuple[str, str], Callable[[dict[str, Any]], tuple[int, dict[str, str], bytes]]] = {}
        self.requests: list[dict[str, Any]] = []
        gateway = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _handle(self, method: str) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(length) if length else b""
                record = {
                    "method": method,
                    "path": parsed.path,
                    "query": parsed.query,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": body,
                }
                gateway.requests.append(record)
                route = gateway.routes.get((method, parsed.path))
                if route is None:
                    status, headers, payload = (
                        404,
                        {"Content-Type": "application/json"},
                        b'{"error":"no route"}',
                    )
                else:
                    status, headers, payload = route(record)
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self) -> None:
                self._handle("GET")

            def do_POST(self) -> None:
                self._handle("POST")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.server.server_address[:2]
        self.url = f"http://{host}:{port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def json_response(payload: Any, status: int = 200) -> tuple[int, dict[str, str], bytes]:
    return status, {"Content-Type": "application/json"}, json.dumps(payload).encode()


class ConnectorTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.gateway = FakeGateway()

    def tearDown(self) -> None:
        self.gateway.close()

    def client(self, ids: dict[str, str] | None = None) -> GatewayClient:
        return GatewayClient(
            gateway_url=self.gateway.url,
            connector_ids=ids if ids is not None else {
                "box": "conn_box",
                "pinecone": "conn_pc",
                "deepgram": "conn_dg",
            },
            timeout=5,
            max_response_bytes=1024 * 1024,
        )

    def test_discovers_connection_from_gateway_list(self) -> None:
        base = self.gateway.url

        def list_route(record: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
            return json_response(
                {
                    "connections": [
                        {
                            "provider": "box",
                            "id": "conn_box",
                            "gateway_base_url": f"{base}/box/conn_box",
                        }
                    ]
                }
            )

        self.gateway.routes[("GET", "/list")] = list_route
        self.gateway.routes[("GET", "/box/conn_box/2.0/folders/0/items")] = (
            lambda record: json_response(
                {"entries": [{"id": "42", "name": "SecondOpinion", "type": "folder"}],
                 "total_count": 1}
            )
        )
        client = self.client(ids={})
        folder_id = client.box_ensure_folder()
        self.assertEqual(folder_id, "42")
        self.assertEqual(self.gateway.requests[0]["path"], "/list")
        self.assertEqual(
            self.gateway.requests[1]["path"], "/box/conn_box/2.0/folders/0/items"
        )

    def test_box_archive_creates_folder_and_uploads(self) -> None:
        def list_root(record: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
            return json_response({"entries": [], "total_count": 0})

        def create_folder(record: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
            return json_response({"id": "77", "name": "SecondOpinion"}, 201)

        def upload(record: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
            return json_response({"entries": [{"id": "file-99"}]}, 201)

        self.gateway.routes[("GET", "/box/conn_box/2.0/folders/0/items")] = list_root
        self.gateway.routes[("POST", "/box/conn_box/2.0/folders")] = create_folder
        self.gateway.routes[("POST", "/box/conn_box/upload/files/content")] = upload

        case = {"id": "abc123", "verdict": "SCAM", "message": "example"}
        file_id = self.client().box_archive_case(case)
        self.assertEqual(file_id, "file-99")

        folder_request = self.gateway.requests[1]
        self.assertEqual(folder_request["method"], "POST")
        self.assertEqual(
            json.loads(folder_request["body"]),
            {"name": "SecondOpinion", "parent": {"id": "0"}},
        )

        upload_request = self.gateway.requests[2]
        self.assertEqual(upload_request["method"], "POST")
        self.assertNotIn("authorization", upload_request["headers"])
        self.assertNotIn("api-key", upload_request["headers"])
        content_type = upload_request["headers"]["content-type"]
        self.assertTrue(content_type.startswith("multipart/form-data; boundary="))
        body = upload_request["body"]
        attributes_pos = body.index(b'name="attributes"')
        file_pos = body.index(b'name="file"; filename="case-abc123.json"')
        self.assertLess(attributes_pos, file_pos)
        self.assertIn(b'"parent": {"id": "77"}', body)
        self.assertIn(b'"verdict": "SCAM"', body)

    def test_deepgram_tts_success_and_failure(self) -> None:
        audio = b"ID3" + b"\x00" * 64

        def speak(record: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
            return 200, {"Content-Type": "audio/mpeg"}, audio

        self.gateway.routes[("POST", "/deepgram/conn_dg/v1/speak")] = speak
        result = self.client().deepgram_tts("Your message looks suspicious.")
        self.assertEqual(result, audio)
        record = self.gateway.requests[0]
        self.assertEqual(
            urllib.parse.parse_qs(record["query"]),
            {"model": ["aura-asteria-en"]},
        )
        self.assertEqual(
            json.loads(record["body"]), {"text": "Your message looks suspicious."}
        )
        self.assertEqual(record["headers"]["accept"], "audio/mpeg")
        self.assertNotIn("authorization", record["headers"])

        self.gateway.routes[("POST", "/deepgram/conn_dg/v1/speak")] = (
            lambda record: (400, {"Content-Type": "application/json"}, b'{"err":"bad"}')
        )
        with self.assertRaises(ConnectorError):
            self.client().deepgram_tts("hello", model="other-model")

    def test_pinecone_embed_upsert_and_search(self) -> None:
        embed_route = ("POST", "/pinecone/conn_pc/embed")
        self.gateway.routes[embed_route] = lambda record: json_response(
            {"data": [{"values": [0.1, 0.2, 0.3]}, {"values": [0.4, 0.5, 0.6]}]}
        )
        vectors = self.client().pinecone_embed(
            ["first", "second"], input_type="passage"
        )
        self.assertEqual(vectors, [[0.1, 0.2, 0.3], [0.4, 0.5, 0.6]])
        record = self.gateway.requests[0]
        self.assertEqual(record["headers"]["x-pinecone-api-version"], "2026-10")
        sent_embed = json.loads(record["body"])
        self.assertEqual(sent_embed["model"], "multilingual-e5-large")
        self.assertEqual(sent_embed["parameters"], {"input_type": "passage"})

        upsert_path = (
            "/pinecone/conn_pc/indexes/second-opinion-patterns"
            "/namespaces/scam-patterns/documents/upsert"
        )
        self.gateway.routes[("POST", upsert_path)] = lambda record: json_response(
            {"upserted_count": 1}, 202
        )
        count = self.client().pinecone_upsert_patterns(
            [{"id": "pattern-1", "label": "Parcel fee", "text": "fake parcel fee"}]
        )
        self.assertEqual(count, 1)
        upsert_request = self.gateway.requests[-1]
        self.assertEqual(
            json.loads(upsert_request["body"])["documents"][0]["_id"],
            "pattern-1",
        )
        self.assertEqual(
            json.loads(upsert_request["body"])["documents"][0]["embedding"],
            [0.1, 0.2, 0.3],
        )

        search_path = (
            "/pinecone/conn_pc/indexes/second-opinion-patterns"
            "/namespaces/scam-patterns/documents/search"
        )
        self.gateway.routes[("POST", search_path)] = lambda record: json_response(
            {
                "matches": [
                    {
                        "_id": "pattern-1",
                        "_score": 0.91,
                        "label": "Parcel fee",
                        "text": "fake parcel fee",
                        "severity": "strong",
                    }
                ]
            }
        )
        matches = self.client().pinecone_search_vector([0.1, 0.2, 0.3], top_k=2)
        self.assertEqual(
            matches,
            [
                {
                    "id": "pattern-1",
                    "score": 0.91,
                    "label": "Parcel fee",
                    "text": "fake parcel fee",
                    "severity": "strong",
                }
            ],
        )
        search_request = self.gateway.requests[-1]
        sent_search = json.loads(search_request["body"])
        self.assertEqual(sent_search["top_k"], 2)
        self.assertEqual(
            sent_search["score_by"],
            [
                {
                    "type": "dense_vector",
                    "fields": ["embedding"],
                    "values": [0.1, 0.2, 0.3],
                }
            ],
        )

        text_matches = self.client().pinecone_search_text("parcel fee", top_k=1)
        self.assertEqual(text_matches[0]["id"], "pattern-1")
        self.assertEqual(
            json.loads(self.gateway.requests[-2]["body"])["parameters"],
            {"input_type": "query"},
        )

        delete_path = (
            "/pinecone/conn_pc/indexes/second-opinion-patterns"
            "/namespaces/scam-patterns/documents/delete"
        )
        self.gateway.routes[("POST", delete_path)] = lambda record: json_response(
            {}, 202
        )
        deleted = self.client().pinecone_delete_documents(delete_all=True)
        self.assertEqual(deleted, 0)
        self.assertEqual(json.loads(self.gateway.requests[-1]["body"]), {"delete_all": True})
        client = self.client()
        client.pinecone_delete_documents(ids=["smoke-postnl-fee"])
        self.assertEqual(
            json.loads(self.gateway.requests[-1]["body"]),
            {"ids": ["smoke-postnl-fee"]},
        )

    def test_refuses_caller_supplied_credentials_and_reports_http_errors(self) -> None:
        client = self.client()
        for header in ("Authorization", "Api-Key", "X-Api-Key"):
            with self.subTest(header=header):
                with self.assertRaises(ConnectorError):
                    client.request("box", "/2.0/users/me", headers={header: "secret"})
        self.assertEqual(self.gateway.requests, [])

        self.gateway.routes[("POST", "/box/conn_box/upload/files/content")] = (
            lambda record: (403, {"Content-Type": "application/json"},
                            b'{"message":"endpoint is not supported"}')
        )
        response = client.request(
            "box", "/upload/files/content", method="POST", body=b"x"
        )
        self.assertEqual(response.status, 403)
        self.assertIn("not supported", response.error_summary())
        with self.assertRaises(ConnectorError):
            client.box_archive_case({"id": "abc", "verdict": "SCAM"})

        with self.assertRaises(ConnectorError):
            self.client(ids={}).request("box", "/2.0/users/me")


if __name__ == "__main__":
    unittest.main()
