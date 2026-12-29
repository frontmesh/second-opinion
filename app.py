#!/usr/bin/env python3
"""Second Opinion HTTP server. Python standard library only."""

from __future__ import annotations

import json
import logging
import secrets
import sys
import urllib.parse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import config
import rules
import views
from connectors import GatewayClient
from store import CaseStore

logger = logging.getLogger("second_opinion")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; media-src 'self'; "
        "img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    ),
}


class RequestError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


class AppContext:
    def __init__(
        self,
        store: CaseStore,
        audio_dir: Path | str,
        gateway: GatewayClient | None = None,
    ) -> None:
        self.store = store
        self.audio_dir = Path(audio_dir)
        self.gateway = gateway or GatewayClient()

    def audio_path(self, case_id: str) -> Path:
        return self.audio_dir / f"{case_id}.mp3"


def utc_now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _new_case_id(store: CaseStore) -> str:
    for _ in range(10):
        case_id = secrets.token_hex(8)
        if store.get(case_id) is None:
            return case_id
    raise RuntimeError("could not allocate a unique case id")


def validate_message(raw: Any) -> str:
    if not isinstance(raw, str):
        raise RequestError(400, "message must be a string")
    message = raw.strip()
    if not message:
        raise RequestError(400, "message must not be empty")
    if len(message) > config.MAX_MESSAGE_CHARS:
        raise RequestError(
            413,
            f"message is too long (limit {config.MAX_MESSAGE_CHARS} characters)",
        )
    return message


def process_message(message: str, ctx: AppContext) -> dict[str, Any]:
    """Run the rule engine, persist the case, and return the case document."""
    analysis = rules.analyze(message)
    case: dict[str, Any] = {
        "id": _new_case_id(ctx.store),
        "created_at": utc_now_iso(),
        "message": message,
        "verdict": analysis["verdict"],
        "summary": analysis["summary"],
        "advice": analysis["advice"],
        "reasons": analysis["reasons"],
        "checks_run": analysis["checks_run"],
        "entities": analysis["entities"],
        "injection": analysis["injection"],
        "model": analysis["model"],
        "engine": analysis.get("engine", ""),
        "delivery": {
            "box": {"status": "pending", "file_id": "", "error": ""},
            "audio": {"status": "pending", "error": ""},
        },
    }
    ctx.store.save(case)
    return case


def _parse_range(header_value: str, size: int) -> tuple[int, int] | None:
    """Parse a single ``bytes=`` range. Returns inclusive bounds or None."""
    if not header_value.startswith("bytes="):
        return None
    spec = header_value[len("bytes=") :].strip()
    if "," in spec or "-" not in spec:
        return None
    start_text, _, end_text = spec.partition("-")
    try:
        if start_text == "":
            suffix = int(end_text)
            if suffix <= 0:
                return None
            start = max(0, size - suffix)
            end = size - 1
        else:
            start = int(start_text)
            end = int(end_text) if end_text else size - 1
    except ValueError:
        return None
    if start < 0 or start >= size or end < start:
        return None
    return start, min(end, size - 1)


def _make_handler(ctx: AppContext) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "SecondOpinion/0.1"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            logger.info(
                "%s %s", self.address_string(), format % args
            )

        def _is_api(self) -> bool:
            return urllib.parse.urlsplit(self.path).path.startswith("/api/")

        def _send_bytes(
            self,
            status: int,
            body: bytes,
            content_type: str,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            self.close_connection = True
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            for key, value in SECURITY_HEADERS.items():
                self.send_header(key, value)
            for key, value in (extra_headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _send_html(
            self, status: int, body: str, extra_headers: dict[str, str] | None = None
        ) -> None:
            headers = {"Cache-Control": "no-store"}
            headers.update(extra_headers or {})
            self._send_bytes(
                status,
                body.encode("utf-8"),
                "text/html; charset=utf-8",
                headers,
            )

        def _send_json(
            self,
            status: int,
            payload: Any,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers = {"Cache-Control": "no-store"}
            headers.update(extra_headers or {})
            self._send_bytes(
                status, body, "application/json; charset=utf-8", headers
            )

        def _send_error_page(self, status: int, title: str, message: str) -> None:
            if self._is_api():
                self._send_json(status, {"error": message})
            else:
                self._send_html(status, views.error_page(title, message))

        def _read_body(self, limit: int) -> bytes:
            raw_length = self.headers.get("Content-Length")
            if raw_length is None:
                return b""
            try:
                length = int(raw_length)
            except ValueError as exc:
                raise RequestError(400, "invalid Content-Length") from exc
            if length < 0:
                raise RequestError(400, "invalid Content-Length")
            if length > limit:
                raise RequestError(413, "request body is too large")
            return self.rfile.read(length) if length else b""

        def _path_segments(self) -> list[str]:
            raw_path = urllib.parse.urlsplit(self.path).path
            return [
                urllib.parse.unquote(segment)
                for segment in raw_path.split("/")
                if segment
            ]

        def _serve_audio(self, case_id: str) -> None:
            case = ctx.store.get(case_id)
            if case is None:
                self._send_error_page(404, "Case not found", "That case does not exist.")
                return
            path = ctx.audio_path(case_id)
            if not path.is_file():
                self._send_bytes(
                    404,
                    b"Audio is not available for this case.\n",
                    "text/plain; charset=utf-8",
                    {"Cache-Control": "no-store"},
                )
                return
            data = path.read_bytes()
            size = len(data)
            range_header = self.headers.get("Range")
            if range_header:
                byte_range = _parse_range(range_header, size)
                if byte_range is None:
                    self._send_bytes(
                        416,
                        b"Requested range not satisfiable\n",
                        "text/plain; charset=utf-8",
                        {"Content-Range": f"bytes */{size}", "Cache-Control": "no-store"},
                    )
                    return
                start, end = byte_range
                chunk = data[start : end + 1]
                self._send_bytes(
                    206,
                    chunk,
                    "audio/mpeg",
                    {
                        "Accept-Ranges": "bytes",
                        "Content-Range": f"bytes {start}-{end}/{size}",
                        "Cache-Control": "private, max-age=3600",
                    },
                )
                return
            self._send_bytes(
                200,
                data,
                "audio/mpeg",
                {
                    "Accept-Ranges": "bytes",
                    "Cache-Control": "private, max-age=3600",
                },
            )

        def do_GET(self) -> None:
            try:
                segments = self._path_segments()
                if segments == []:
                    self._send_html(200, views.index_page())
                    return
                if segments == ["cases"]:
                    cases = ctx.store.list_recent(config.CASE_LIST_LIMIT)
                    self._send_html(200, views.cases_page(cases))
                    return
                if len(segments) == 2 and segments[0] == "case":
                    case = ctx.store.get(segments[1])
                    if case is None:
                        self._send_error_page(
                            404, "Case not found", "That case does not exist."
                        )
                        return
                    self._send_html(
                        200,
                        views.case_page(
                            case,
                            audio_available=ctx.audio_path(case["id"]).is_file(),
                        ),
                    )
                    return
                if (
                    len(segments) == 3
                    and segments[0] == "case"
                    and segments[2] == "audio.mp3"
                ):
                    self._serve_audio(segments[1])
                    return
                if (
                    len(segments) == 4
                    and segments[:3] == ["api", "v1", "cases"]
                ):
                    case = ctx.store.get(segments[3])
                    if case is None:
                        self._send_json(404, {"error": "case not found"})
                        return
                    self._send_json(200, case)
                    return
                self._send_error_page(
                    404, "Not found", "There is no page at that address."
                )
            except Exception:
                logger.exception("unhandled error in GET")
                self._send_error_page(
                    500, "Something went wrong", "The request could not be completed."
                )

        def do_POST(self) -> None:
            try:
                segments = self._path_segments()
                if segments == ["check"]:
                    content_type = self.headers.get("Content-Type", "")
                    if not content_type.lower().startswith(
                        "application/x-www-form-urlencoded"
                    ):
                        raise RequestError(
                            400, "expected application/x-www-form-urlencoded"
                        )
                    body = self._read_body(config.MAX_MESSAGE_CHARS * 4 + 1024)
                    try:
                        form = urllib.parse.parse_qs(
                            body.decode("utf-8"), keep_blank_values=True
                        )
                    except UnicodeDecodeError as exc:
                        raise RequestError(400, "form body must be UTF-8") from exc
                    raw_message = form.get("message", [""])[0]
                    message = validate_message(raw_message)
                    case = process_message(message, ctx)
                    self._send_bytes(
                        303,
                        b"",
                        "text/plain; charset=utf-8",
                        {"Location": f"/case/{case['id']}", "Cache-Control": "no-store"},
                    )
                    return
                if segments == ["api", "v1", "check"]:
                    content_type = self.headers.get("Content-Type", "")
                    if not content_type.lower().startswith("application/json"):
                        raise RequestError(400, "expected application/json")
                    body = self._read_body(config.MAX_API_BODY_BYTES)
                    try:
                        payload = json.loads(body.decode("utf-8"))
                    except (UnicodeDecodeError, ValueError) as exc:
                        raise RequestError(400, "request body must be valid JSON") from exc
                    if not isinstance(payload, dict):
                        raise RequestError(400, "request body must be a JSON object")
                    message = validate_message(payload.get("message"))
                    case = process_message(message, ctx)
                    self._send_json(
                        201,
                        case,
                        {"Location": f"/api/v1/cases/{case['id']}"},
                    )
                    return
                self._send_error_page(
                    404, "Not found", "There is no endpoint at that address."
                )
            except RequestError as exc:
                self._send_error_page(exc.status, "Bad request", exc.message)
            except Exception:
                logger.exception("unhandled error in POST")
                self._send_error_page(
                    500, "Something went wrong", "The request could not be completed."
                )

        def do_HEAD(self) -> None:
            self.send_response(405)
            self.send_header("Allow", "GET, POST")
            self.send_header("Content-Length", "0")
            self.end_headers()

    return Handler


def create_server(
    host: str, port: int, ctx: AppContext
) -> ThreadingHTTPServer:
    handler = _make_handler(ctx)
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    server.app_ctx = ctx  # type: ignore[attr-defined]
    return server


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    config.AUDIO_DIR.mkdir(parents=True, exist_ok=True)
    store = CaseStore(config.DB_PATH)
    store.init()
    ctx = AppContext(store=store, audio_dir=config.AUDIO_DIR)
    server = create_server(config.HOST, config.PORT, ctx)
    logger.info(
        "Second Opinion listening on http://%s:%s (db=%s)",
        config.HOST,
        config.PORT,
        config.DB_PATH,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("shutting down")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
