#!/usr/bin/env python3
"""Smoke-test the Box, Pinecone, and Deepgram connectors from inside the Sprite.

Run on the Sprite:
    python3 /home/sprite/second-opinion/scripts/connector_smoke.py

By default Box is only read (folder lookup). Pass --box-write to also upload
``case-smoke-<timestamp>.json`` to /SecondOpinion.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config  # noqa: E402
from connectors import ConnectorError, GatewayClient  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--box-write", action="store_true")
    args = parser.parse_args()

    client = GatewayClient()
    ok = True

    listing = client.list_connections()
    providers = sorted(
        str(item.get("provider", "")) for item in listing.get("connections", [])
    )
    print(f"connections: {', '.join(providers) or '(none)'}")

    try:
        folder_id = client.box_ensure_folder()
        print(f"box: /{config.BOX_FOLDER_NAME} folder id {folder_id}")
        if args.box_write:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            case_id = f"smoke-{stamp}"
            file_id = client.box_archive_case(
                {
                    "id": case_id,
                    "created_at": stamp,
                    "note": "Second Opinion connector smoke test",
                }
            )
            print(f"box: uploaded case-{case_id}.json as file {file_id}")
    except ConnectorError as exc:
        ok = False
        print(f"box: FAILED: {exc}")

    try:
        matches = client.pinecone_search_text(
            "PostNL parcel fee payment scam", top_k=3
        )
        print(f"pinecone: {len(matches)} match(es)")
        for match in matches:
            print(
                f"  {match['id']} score={match['score']:.3f} "
                f"label={match.get('label', '')}"
            )
    except ConnectorError as exc:
        ok = False
        print(f"pinecone: FAILED: {exc}")

    try:
        audio = client.deepgram_tts("Second Opinion connector check.")
        print(f"deepgram: {len(audio)} bytes of audio")
    except ConnectorError as exc:
        ok = False
        print(f"deepgram: FAILED: {exc}")

    print("--")
    print(json.dumps({"ok": ok}))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
