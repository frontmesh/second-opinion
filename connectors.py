"""Clients for the Fly Sprites connector gateway.

The Sprite never holds Box, Pinecone, or Deepgram credentials. Requests go to
the gateway, which identifies the calling Sprite and attaches the stored
credential. This module therefore never sends an Authorization or API-key
header; callers are blocked from doing so.
"""

from __future__ import annotations

import json
import secrets
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

import config


class ConnectorError(RuntimeError):
    """Raised when a connector is missing, denies access, or returns an error."""


_FORBIDDEN_HEADERS = {"authorization", "api-key", "x-api-key"}


@dataclass
class GatewayResponse:
    status: int
    headers: dict[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))

    def error_summary(self) -> str:
        text = self.body.decode("utf-8", errors="replace").strip()
        return f"HTTP {self.status}: {text[:240]}"


class GatewayClient:
    """Minimal HTTP client for ``<gateway>/<provider>/<connection_id>/<path>``."""

    def __init__(
        self,
        gateway_url: str | None = None,
        connector_ids: dict[str, str] | None = None,
        timeout: float | None = None,
        max_response_bytes: int | None = None,
    ) -> None:
        self.gateway_url = (gateway_url or config.SPRITE_GATEWAY_URL).rstrip("/")
        self.connector_ids = dict(
            config.CONNECTOR_IDS if connector_ids is None else connector_ids
        )
        self.timeout = (
            config.CONNECTOR_TIMEOUT_SECONDS if timeout is None else timeout
        )
        self.max_response_bytes = (
            config.CONNECTOR_MAX_RESPONSE_BYTES
            if max_response_bytes is None
            else max_response_bytes
        )

    def list_connections(self) -> dict[str, Any]:
        response = self._open(
            urllib.request.Request(f"{self.gateway_url}/list", method="GET")
        )
        if response.status != 200:
            raise ConnectorError(
                f"gateway list failed: {response.error_summary()}"
            )
        try:
            return response.json()
        except (ValueError, UnicodeDecodeError) as exc:
            raise ConnectorError("gateway list returned invalid JSON") from exc

    def _connection_base_url(self, provider: str) -> str:
        provider = provider.strip().lower()
        connection_id = self.connector_ids.get(provider, "").strip()
        if connection_id:
            return f"{self.gateway_url}/{provider}/{connection_id}"

        listing = self.list_connections()
        for connection in listing.get("connections", []):
            if str(connection.get("provider", "")).lower() != provider:
                continue
            base_url = connection.get("gateway_base_url")
            if base_url:
                return str(base_url).rstrip("/")
            found_id = connection.get("id") or connection.get("connection_id")
            if found_id:
                return f"{self.gateway_url}/{provider}/{found_id}"
        raise ConnectorError(
            f"no connected {provider} connector is available to this Sprite"
        )

    def _open(
        self,
        request: urllib.request.Request,
        timeout: float | None = None,
    ) -> GatewayResponse:
        effective_timeout = self.timeout if timeout is None else timeout
        try:
            with urllib.request.urlopen(request, timeout=effective_timeout) as resp:
                body = resp.read(self.max_response_bytes + 1)
                if len(body) > self.max_response_bytes:
                    raise ConnectorError("connector response exceeded size cap")
                headers = {k.lower(): v for k, v in resp.headers.items()}
                return GatewayResponse(resp.status, headers, body)
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read(self.max_response_bytes + 1)
                headers = {k.lower(): v for k, v in (exc.headers or {}).items()}
                return GatewayResponse(exc.code, headers, body)
            finally:
                exc.close()
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ConnectorError(f"connector request failed: {exc}") from exc

    def request(
        self,
        provider: str,
        path: str,
        method: str = "GET",
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> GatewayResponse:
        clean_headers: dict[str, str] = {}
        for key, value in (headers or {}).items():
            if key.strip().lower() in _FORBIDDEN_HEADERS:
                raise ConnectorError(
                    "connector requests must not carry provider credentials"
                )
            clean_headers[key] = value
        clean_headers.setdefault("User-Agent", "second-opinion/0.1")

        base_url = self._connection_base_url(provider)
        url = f"{base_url}/{path.lstrip('/')}"
        request = urllib.request.Request(
            url, data=body, headers=clean_headers, method=method
        )
        return self._open(request, timeout=timeout)

    def box_ensure_folder(self, folder_name: str | None = None) -> str:
        name = folder_name or config.BOX_FOLDER_NAME
        offset = 0
        for _ in range(10):
            path = (
                "/2.0/folders/0/items?fields=id,name,type&limit=1000"
                f"&offset={offset}"
            )
            response = self.request("box", path)
            if response.status != 200:
                raise ConnectorError(
                    f"Box folder listing failed: {response.error_summary()}"
                )
            payload = response.json()
            entries = payload.get("entries", [])
            for entry in entries:
                if entry.get("type") == "folder" and entry.get("name") == name:
                    return str(entry["id"])
            total = int(payload.get("total_count", len(entries)))
            offset += len(entries)
            if not entries or offset >= total:
                break

        body = json.dumps(
            {"name": name, "parent": {"id": "0"}}
        ).encode("utf-8")
        response = self.request(
            "box",
            "/2.0/folders",
            method="POST",
            body=body,
            headers={"Content-Type": "application/json"},
        )
        if response.status not in (200, 201):
            raise ConnectorError(
                f"Box folder creation failed: {response.error_summary()}"
            )
        return str(response.json()["id"])

    def box_archive_case(self, case: dict[str, Any]) -> str:
        """Upload ``case-<id>.json`` to ``/SecondOpinion`` and return the file ID."""
        folder_id = self.box_ensure_folder()
        file_name = f"case-{case['id']}.json"
        payload = json.dumps(
            case, ensure_ascii=False, indent=2, sort_keys=True
        ).encode("utf-8")
        attributes = json.dumps(
            {"name": file_name, "parent": {"id": folder_id}}
        ).encode("utf-8")

        boundary = f"----second-opinion-{secrets.token_hex(12)}"
        parts: list[bytes] = []
        parts.append(
            (
                f"--{boundary}\r\n"
                'Content-Disposition: form-data; name="attributes"\r\n'
                "Content-Type: application/json\r\n\r\n"
            ).encode("utf-8")
        )
        parts.append(attributes)
        parts.append(b"\r\n")
        parts.append(
            (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="file"; filename="{file_name}"\r\n'
                "Content-Type: application/json\r\n\r\n"
            ).encode("utf-8")
        )
        parts.append(payload)
        parts.append(b"\r\n")
        parts.append(f"--{boundary}--\r\n".encode("utf-8"))
        body = b"".join(parts)

        response = self.request(
            "box",
            "/upload/files/content",
            method="POST",
            body=body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            timeout=max(self.timeout, 30.0),
        )
        if response.status not in (200, 201):
            raise ConnectorError(
                f"Box upload failed: {response.error_summary()}"
            )
        try:
            entries = response.json().get("entries", [])
            if not entries:
                raise ConnectorError("Box upload response had no file entry")
            return str(entries[0]["id"])
        except (ValueError, KeyError, TypeError) as exc:
            raise ConnectorError("Box upload returned an unexpected response") from exc

    def deepgram_tts(
        self, text: str, model: str | None = None
    ) -> bytes:
        tts_model = model or config.DEEPGRAM_TTS_MODEL
        path = "/v1/speak?model=" + urllib.parse.quote(tts_model, safe="")
        body = json.dumps({"text": text}).encode("utf-8")
        response = self.request(
            "deepgram",
            path,
            method="POST",
            body=body,
            headers={"Content-Type": "application/json", "Accept": "audio/mpeg"},
            timeout=max(self.timeout, 30.0),
        )
        if response.status != 200:
            raise ConnectorError(
                f"Deepgram TTS failed: {response.error_summary()}"
            )
        content_type = response.headers.get("content-type", "")
        if not content_type.startswith("audio/"):
            raise ConnectorError(
                f"Deepgram TTS returned unexpected content type: {content_type!r}"
            )
        if not response.body:
            raise ConnectorError("Deepgram TTS returned empty audio")
        return response.body

    def _pinecone_headers(self) -> dict[str, str]:
        return {
            "Content-Type": "application/json",
            "X-Pinecone-Api-Version": config.PINECONE_API_VERSION,
        }

    def pinecone_embed(
        self,
        texts: list[str],
        input_type: str = "query",
        model: str | None = None,
    ) -> list[list[float]]:
        embed_model = model or config.PINECONE_EMBED_MODEL
        payload = {
            "model": embed_model,
            "inputs": [{"text": text} for text in texts],
            "parameters": {"input_type": input_type},
        }
        response = self.request(
            "pinecone",
            "/embed",
            method="POST",
            body=json.dumps(payload).encode("utf-8"),
            headers=self._pinecone_headers(),
        )
        if response.status != 200:
            raise ConnectorError(
                f"Pinecone embedding failed: {response.error_summary()}"
            )
        try:
            data = response.json()
            return [list(item["values"]) for item in data["data"]]
        except (ValueError, KeyError, TypeError, UnicodeDecodeError) as exc:
            raise ConnectorError(
                "Pinecone embedding returned an unexpected response"
            ) from exc

    def pinecone_upsert_patterns(
        self,
        patterns: list[dict[str, Any]],
        index: str | None = None,
        namespace: str | None = None,
    ) -> int:
        """Embed and upsert seeded scam-pattern documents."""
        index_name = index or config.PINECONE_INDEX
        ns = config.PINECONE_NAMESPACE if namespace is None else namespace
        if not patterns:
            return 0
        vectors = self.pinecone_embed(
            [str(pattern["text"]) for pattern in patterns],
            input_type="passage",
        )
        documents = []
        for pattern, vector in zip(patterns, vectors):
            documents.append(
                {
                    "_id": str(pattern["id"]),
                    config.PINECONE_VECTOR_FIELD: vector,
                    "label": str(pattern.get("label", "")),
                    "text": str(pattern["text"]),
                    "severity": str(pattern.get("severity", "medium")),
                }
            )
        path = (
            f"/indexes/{urllib.parse.quote(index_name, safe='')}"
            f"/namespaces/{urllib.parse.quote(ns, safe='')}/documents/upsert"
        )
        response = self.request(
            "pinecone",
            path,
            method="POST",
            body=json.dumps({"documents": documents}).encode("utf-8"),
            headers=self._pinecone_headers(),
        )
        if response.status not in (200, 202):
            raise ConnectorError(
                f"Pinecone upsert failed: {response.error_summary()}"
            )
        try:
            return int(response.json().get("upserted_count", len(documents)))
        except (ValueError, TypeError, UnicodeDecodeError):
            return len(documents)

    def pinecone_delete_documents(
        self,
        ids: list[str] | None = None,
        *,
        delete_all: bool = False,
        index: str | None = None,
        namespace: str | None = None,
    ) -> int:
        """Delete documents by ID or clear the namespace."""
        index_name = index or config.PINECONE_INDEX
        ns = config.PINECONE_NAMESPACE if namespace is None else namespace
        path = (
            f"/indexes/{urllib.parse.quote(index_name, safe='')}"
            f"/namespaces/{urllib.parse.quote(ns, safe='')}/documents/delete"
        )
        if delete_all:
            payload: dict[str, Any] = {"delete_all": True}
        else:
            payload = {"ids": list(ids or [])}
        response = self.request(
            "pinecone",
            path,
            method="POST",
            body=json.dumps(payload).encode("utf-8"),
            headers=self._pinecone_headers(),
        )
        if response.status not in (200, 202):
            raise ConnectorError(
                f"Pinecone delete failed: {response.error_summary()}"
            )
        try:
            return int(response.json().get("matched_records", 0))
        except (ValueError, TypeError, UnicodeDecodeError):
            return 0

    def pinecone_search_vector(
        self,
        vector: list[float],
        index: str | None = None,
        namespace: str | None = None,
        top_k: int = 3,
    ) -> list[dict[str, Any]]:
        index_name = index or config.PINECONE_INDEX
        ns = config.PINECONE_NAMESPACE if namespace is None else namespace
        path = (
            f"/indexes/{urllib.parse.quote(index_name, safe='')}"
            f"/namespaces/{urllib.parse.quote(ns, safe='')}/documents/search"
        )
        payload = {
            "top_k": top_k,
            "score_by": [
                {
                    "type": "dense_vector",
                    "fields": [config.PINECONE_VECTOR_FIELD],
                    "values": vector,
                }
            ],
            "include_fields": ["label", "text", "severity"],
        }
        response = self.request(
            "pinecone",
            path,
            method="POST",
            body=json.dumps(payload).encode("utf-8"),
            headers=self._pinecone_headers(),
        )
        if response.status != 200:
            raise ConnectorError(
                f"Pinecone search failed: {response.error_summary()}"
            )
        try:
            data = response.json()
        except (ValueError, UnicodeDecodeError) as exc:
            raise ConnectorError("Pinecone search returned invalid JSON") from exc
        matches = []
        for match in data.get("matches", []):
            matches.append(
                {
                    "id": match.get("_id", match.get("id", "")),
                    "score": float(match.get("_score", match.get("score", 0.0))),
                    "label": match.get("label", ""),
                    "text": match.get("text", ""),
                    "severity": match.get("severity", "medium"),
                }
            )
        return matches

    def pinecone_search_text(
        self,
        text: str,
        index: str | None = None,
        namespace: str | None = None,
        top_k: int = 3,
    ) -> list[dict[str, Any]]:
        vectors = self.pinecone_embed([text], input_type="query")
        if not vectors:
            raise ConnectorError("Pinecone embedding returned no vectors")
        return self.pinecone_search_vector(
            vectors[0], index=index, namespace=namespace, top_k=top_k
        )
