#!/usr/bin/env python3
"""Seed the 15 scam patterns into Pinecone namespace ``scam-patterns``.

Run from inside the Sprite so the call goes through the Sprites connector:
    python3 /home/sprite/second-opinion/scripts/seed_pinecone.py

Clears the namespace first so the old smoke vector is removed, upserts the 15
seeded documents, then polls until a sample search returns a seeded pattern.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config  # noqa: E402
import patterns  # noqa: E402
from connectors import ConnectorError, GatewayClient  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--wait-seconds",
        type=int,
        default=45,
        help="maximum seconds to poll for searchable documents",
    )
    args = parser.parse_args()

    client = GatewayClient()
    try:
        try:
            client.pinecone_delete_documents(delete_all=True)
            print("cleared existing documents in", config.PINECONE_NAMESPACE)
            time.sleep(2)
        except ConnectorError as exc:
            print(f"delete_all failed ({exc}); deleting known smoke id instead")
            client.pinecone_delete_documents(ids=["smoke-postnl-fee"])
            time.sleep(1)

        count = client.pinecone_upsert_patterns(patterns.SEED_PATTERNS)
        print(f"upserted {count} pattern document(s) into {config.PINECONE_INDEX}")

        deadline = time.monotonic() + max(0, args.wait_seconds)
        seed_ids = {pattern["id"] for pattern in patterns.SEED_PATTERNS}
        last_ids: list[str] = []
        while time.monotonic() < deadline:
            matches = client.pinecone_search_text(
                "PostNL parcel delivery fee scam", top_k=5
            )
            last_ids = [str(match.get("id", "")) for match in matches]
            if any(item in seed_ids for item in last_ids):
                print("search check passed; top matches:")
                for match in matches:
                    print(
                        f"  {match['id']} score={match['score']:.3f} "
                        f"label={match.get('label', '')}"
                    )
                return 0
            time.sleep(3)
        print(f"search check did not see seeded documents yet: {last_ids}")
        return 1
    except ConnectorError as exc:
        print(f"Pinecone seed failed: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
