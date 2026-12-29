# Second Opinion

An evidence-based analyzer for suspicious SMS, DMs and emails, running on Fly.io Sprites.

Paste a message. The service runs deterministic checks on what it contains — links, domains, brand claims, payment or credential requests, known scam patterns — and returns a verdict with the evidence behind each reason. The model extracts fields and phrases the explanation; it cannot change the verdict.

**Status:** work in progress for Hack-mas 2026 (Dec 26, 2026 – Jan 1, 2027).

## What it does not do

- It does not click links in a browser, execute scripts, or send credentials anywhere.
- It does not guarantee a message is safe. `NO_RED_FLAGS` means none of the checks fired; verify through the official app or the number on your card.
- It does not replace reporting a scam to your bank or the authorities.
