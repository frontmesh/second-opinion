#!/usr/bin/env python3
"""Second Opinion HTTP server. Python standard library only."""

from __future__ import annotations

import copy
import ipaddress
import json
import logging
import math
import re
import secrets
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import config
import model
import rules
import views
from connectors import GatewayClient
from ratelimit import RateLimiter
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
        *,
        pinecone_enabled: bool = True,
        model_enabled: bool = True,
        delivery_enabled: bool = True,
        rate_limiter: RateLimiter | None = None,
    ) -> None:
        self.store = store
        self.audio_dir = Path(audio_dir)
        self.gateway = gateway or GatewayClient()
        self.pinecone_enabled = pinecone_enabled
        self.model_enabled = model_enabled
        self.delivery_enabled = delivery_enabled
        self.rate_limiter = rate_limiter or RateLimiter(
            config.RATE_LIMIT_MAX_REQUESTS, config.RATE_LIMIT_WINDOW_SECONDS
        )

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


def _safe_error(exc: BaseException) -> str:
    text = re.sub(r"\s+", " ", f"{type(exc).__name__}: {exc}").strip()
    return text[:240]


def _build_audio_text(case: dict[str, Any]) -> str:
    verdict_words = str(case.get("verdict", "")).replace("_", " ").lower()
    parts = [
        f"Second Opinion verdict: {verdict_words}.",
        str(case.get("summary", "")),
    ]
    advice = case.get("advice") or []
    if advice:
        parts.append("Advice: " + " ".join(str(item) for item in advice))
    return " ".join(part for part in parts if part).strip()[:1900]


def process_message(message: str, ctx: AppContext) -> dict[str, Any]:
    """Run the rule engine, persist the case, and deliver Box/audio copies."""
    case_id = _new_case_id(ctx.store)
    pinecone_search = None
    if ctx.pinecone_enabled:
        def pinecone_search(query: str):
            return ctx.gateway.pinecone_search_text(
                query, top_k=config.PINECONE_TOP_K
            )
    model_extract = None
    if ctx.model_enabled:
        session_id = model.build_session_id(case_id)
        model_holder: dict[str, Any] = {}
        model_deadline = time.monotonic() + config.OPENCODE_TIMEOUT_SECONDS + 1.0

        def run_model() -> None:
            try:
                model_holder["value"] = model.extract_claim(
                    message, session_id=session_id
                )
            except Exception as exc:  # noqa: BLE001 - surfaced through model_extract
                model_holder["error"] = exc

        model_thread = threading.Thread(
            target=run_model, name=f"model-{case_id}", daemon=True
        )
        model_thread.start()

        def model_extract(query: str):
            # The model call starts before the network checks and runs while
            # they fetch/RDAP/Pinecone; this join only waits for what is left.
            model_thread.join(max(0.0, model_deadline - time.monotonic()))
            if model_thread.is_alive():
                raise TimeoutError("model extraction timed out")
            if "error" in model_holder:
                raise model_holder["error"]
            if "value" not in model_holder:
                raise RuntimeError("model extraction returned no result")
            return model_holder["value"]

    analysis = rules.analyze(
        message,
        pinecone_search=pinecone_search,
        model_extract=model_extract,
    )
    case: dict[str, Any] = {
        "id": case_id,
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
    if not ctx.delivery_enabled:
        return case

    # Deepgram TTS: write audio to data/audio, record status, never fail the case.
    try:
        audio_bytes = ctx.gateway.deepgram_tts(_build_audio_text(case))
        if not audio_bytes:
            raise ValueError("Deepgram returned empty audio")
        ctx.audio_dir.mkdir(parents=True, exist_ok=True)
        target = ctx.audio_path(case_id)
        temporary = target.with_suffix(".mp3.tmp")
        temporary.write_bytes(audio_bytes)
        temporary.replace(target)
        audio_status = {"status": "ready", "error": ""}
    except Exception as exc:  # noqa: BLE001 - delivery failure is non-fatal
        logger.warning("audio delivery failed for case %s: %s", case_id, exc)
        audio_status = {"status": "failed", "error": _safe_error(exc)}
    case["delivery"]["audio"] = audio_status
    ctx.store.update(case_id, delivery=case["delivery"])

    # Box archive: upload case-<id>.json to /SecondOpinion, never fail the case.
    archive_case = copy.deepcopy(case)
    archive_case["delivery"]["box"] = {
        "status": "archived",
        "file_id": "",
        "error": "",
    }
    try:
        file_id = ctx.gateway.box_archive_case(archive_case)
        box_status = {"status": "archived", "file_id": str(file_id), "error": ""}
    except Exception as exc:  # noqa: BLE001 - delivery failure is non-fatal
        logger.warning("Box archive failed for case %s: %s", case_id, exc)
        box_status = {"status": "failed", "file_id": "", "error": _safe_error(exc)}
    case["delivery"]["box"] = box_status
    updated = ctx.store.update(case_id, delivery=case["delivery"])
    return updated if updated is not None else case


def _client_ip(handler: BaseHTTPRequestHandler) -> str:
    candidates: list[str] = []
    for header in ("Fly-Client-IP", "X-Real-IP"):
        value = handler.headers.get(header)
        if value:
            candidates.append(value.strip())
    forwarded = handler.headers.get("X-Forwarded-For")
    if forwarded:
        candidates.append(forwarded.split(",")[0].strip())
    candidates.append(handler.client_address[0])
    for candidate in candidates:
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            continue
    return "unknown"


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
        server_version = "SecondOpinion/0.2"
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

        def _send_error_page(
            self,
            status: int,
            title: str,
            message: str,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            if self._is_api():
                self._send_json(status, {"error": message}, extra_headers)
            else:
                self._send_html(
                    status, views.error_page(title, message), extra_headers
                )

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
                if segments in (["check"], ["api", "v1", "check"]):
                    allowed, retry_after = ctx.rate_limiter.allow(_client_ip(self))
                    if not allowed:
                        headers = {
                            "Retry-After": str(max(1, math.ceil(retry_after)))
                        }
                        if self._is_api():
                            self._send_json(
                                429,
                                {"error": "rate limit exceeded, try again later"},
                                headers,
                            )
                        else:
                            self._send_error_page(
                                429,
                                "Too many requests",
                                "Too many submissions from this address. "
                                "Please wait a moment and try again.",
                                headers,
                            )
                        return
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
