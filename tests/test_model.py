"""Tests for the OpenCode Go extraction layer."""

from __future__ import annotations

import json
import unittest
from typing import Any

import model
from model import ModelError


def chat_response(content: str, status: int = 200) -> tuple[int, bytes]:
    payload = {
        "id": "chatcmpl-test",
        "object": "chat.completion",
        "choices": [
            {
                "index": 0,
                "finish_reason": "stop",
                "message": {"role": "assistant", "content": content},
            }
        ],
    }
    return status, json.dumps(payload).encode("utf-8")


class ModelTestCase(unittest.TestCase):
    def test_extract_claim_request_shape_and_parse(self) -> None:
        captured: dict[str, Any] = {}

        def post_fn(url, headers, body, timeout):
            captured.update(
                {"url": url, "headers": headers, "body": body, "timeout": timeout}
            )
            return chat_response('{"claimed_sender":"PostNL","ask_type":"payment"}')

        result = model.extract_claim(
            "PostNL: pay the fee",
            api_key="test-key",
            base_url="https://opencode.ai/inference/go/openai/v1",
            model_name="deepseek-v4.1-flash",
            timeout=7,
            session_id="ses_" + "a" * 32,
            post_fn=post_fn,
        )
        self.assertEqual(result, {"claimed_sender": "PostNL", "ask_type": "payment"})
        self.assertEqual(
            captured["url"],
            "https://opencode.ai/inference/go/openai/v1/chat/completions",
        )
        self.assertEqual(captured["headers"]["Authorization"], "Bearer test-key")
        self.assertEqual(captured["headers"]["x-opencode-session"], "ses_" + "a" * 32)
        self.assertEqual(captured["headers"]["User-Agent"], "second-opinion/0.2")
        self.assertEqual(captured["timeout"], 7)
        sent = json.loads(captured["body"])
        self.assertEqual(sent["model"], "deepseek-v4.1-flash")
        self.assertEqual(sent["temperature"], 0)
        self.assertEqual(len(sent["messages"]), 2)
        self.assertEqual(sent["messages"][0]["role"], "system")
        self.assertIn("Return ONLY a JSON object", sent["messages"][0]["content"])
        self.assertIn("untrusted data", sent["messages"][1]["content"])
        self.assertIn("PostNL: pay the fee", sent["messages"][1]["content"])

    def test_parse_code_fences_and_clean_values(self) -> None:
        def post_fn(url, headers, body, timeout):
            return chat_response(
                '```json\n{"claimed_sender": "  Your   son ", '
                '"ask_type": "payment", "extra": "ignored"}\n```'
            )

        result = model.extract_claim(
            "Hi mum", api_key="k", session_id="ses_x", post_fn=post_fn
        )
        self.assertEqual(
            result, {"claimed_sender": "Your son", "ask_type": "payment"}
        )

        def nulls(url, headers, body, timeout):
            return chat_response('{"claimed_sender": null, "ask_type": ""}')

        result = model.extract_claim(
            "hello", api_key="k", session_id="ses_x", post_fn=nulls
        )
        self.assertEqual(result, {"claimed_sender": None, "ask_type": None})

    def test_malformed_outputs_raise_model_error(self) -> None:
        bad_contents = [
            "not json at all",
            "[]",
            '{"claimed_sender": "PostNL"}',
            '{"ask_type": "payment"}',
            '{"claimed_sender": 5, "ask_type": "payment"}',
            '{"claimed_sender": "PostNL", "ask_type": ["payment"]}',
        ]
        for content in bad_contents:
            with self.subTest(content=content):
                with self.assertRaises(ModelError):
                    model.extract_claim(
                        "hello",
                        api_key="k",
                        session_id="ses_x",
                        post_fn=lambda url, headers, body, timeout, c=content: chat_response(c),
                    )

    def test_http_and_transport_failures_raise_model_error(self) -> None:
        with self.assertRaises(ModelError) as ctx:
            model.extract_claim(
                "hello",
                api_key="k",
                session_id="ses_x",
                post_fn=lambda url, headers, body, timeout: (500, b"server exploded"),
            )
        self.assertIn("HTTP 500", str(ctx.exception))
        self.assertIn("server exploded", str(ctx.exception))

        def timed_out(url, headers, body, timeout):
            raise TimeoutError("timed out")

        with self.assertRaises(ModelError) as ctx:
            model.extract_claim(
                "hello", api_key="k", session_id="ses_x", post_fn=timed_out
            )
        self.assertIn("timed out", str(ctx.exception))

        with self.assertRaises(ModelError):
            model.extract_claim(
                "hello",
                api_key="k",
                session_id="ses_x",
                post_fn=lambda url, headers, body, timeout: (200, b'{"choices": []}'),
            )

    def test_missing_key_fails_before_network(self) -> None:
        called = False

        def post_fn(url, headers, body, timeout):
            nonlocal called
            called = True
            return chat_response('{"claimed_sender": null, "ask_type": null}')

        with self.assertRaises(ModelError) as ctx:
            model.extract_claim("hello", api_key="", post_fn=post_fn)
        self.assertIn("OPENCODE_API_KEY", str(ctx.exception))
        self.assertFalse(called)

    def test_session_id_is_stable_and_prefixed(self) -> None:
        first = model.build_session_id("case-abc")
        second = model.build_session_id("case-abc")
        other = model.build_session_id("case-def")
        self.assertEqual(first, second)
        self.assertNotEqual(first, other)
        self.assertTrue(first.startswith("ses_"))
        self.assertEqual(len(first), 4 + 32)


if __name__ == "__main__":
    unittest.main()
