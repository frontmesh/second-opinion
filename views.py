"""Server-rendered HTML for Second Opinion. No JavaScript, no external assets."""

from __future__ import annotations

import html
from typing import Any

import config
import rules

BASE_CSS = """
:root {
  --paper: #f5f0e6;
  --paper-raised: #fffdf8;
  --ink: #1d1a16;
  --ink-muted: #5c554b;
  --line: #d8cfbe;
  --line-strong: #b9ad97;
  --accent: #1f4a5a;
  --accent-ink: #ffffff;
  --danger: #9e241a;
  --danger-bg: #f9e2de;
  --warn: #7c5100;
  --warn-bg: #fbefd3;
  --ok: #1e5a38;
  --ok-bg: #dfeee3;
  --neutral: #4f4a43;
  --neutral-bg: #e9e4da;
  --radius: 10px;
  --radius-sm: 6px;
  --shadow: 0 1px 0 rgba(29, 26, 22, 0.06), 0 10px 28px rgba(29, 26, 22, 0.07);
  --space-1: 0.35rem;
  --space-2: 0.7rem;
  --space-3: 1.1rem;
  --space-4: 1.7rem;
  --space-5: 2.5rem;
  --font-serif: Georgia, "Iowan Old Style", "Palatino Linotype", serif;
  --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
html { color-scheme: light; }
body {
  margin: 0;
  background: var(--paper);
  color: var(--ink);
  font-family: var(--font-sans);
  line-height: 1.55;
}
a { color: var(--accent); }
a:hover { text-decoration-thickness: 2px; }
code, pre { font-family: var(--font-mono); }
.site-header {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  justify-content: space-between;
  gap: var(--space-2);
  padding: var(--space-3) var(--space-4);
  border-bottom: 1px solid var(--line);
  background: var(--paper-raised);
}
.brand {
  font-family: var(--font-serif);
  font-size: 1.35rem;
  font-weight: 700;
  letter-spacing: 0.01em;
  color: var(--ink);
  text-decoration: none;
}
.site-header nav { display: flex; gap: var(--space-3); font-size: 0.95rem; }
main {
  max-width: 860px;
  margin: 0 auto;
  padding: var(--space-5) var(--space-4);
}
h1, h2, h3 { font-family: var(--font-serif); line-height: 1.2; }
h1 { font-size: clamp(2rem, 5vw, 2.8rem); margin: 0 0 var(--space-2); }
h2 { font-size: 1.3rem; margin: var(--space-5) 0 var(--space-2); }
h3 { font-size: 1.05rem; margin: var(--space-3) 0 var(--space-1); }
p { margin: 0 0 var(--space-2); }
.lede { font-size: 1.1rem; color: var(--ink-muted); max-width: 62ch; }
.panel {
  background: var(--paper-raised);
  border: 1px solid var(--line);
  border-radius: var(--radius);
  box-shadow: var(--shadow);
  padding: var(--space-4);
}
.panel + .panel { margin-top: var(--space-3); }
label { display: block; font-weight: 600; margin-bottom: var(--space-1); }
textarea {
  width: 100%;
  min-height: 13rem;
  resize: vertical;
  padding: var(--space-3);
  border: 1px solid var(--line-strong);
  border-radius: var(--radius-sm);
  background: #ffffff;
  color: var(--ink);
  font: inherit;
  line-height: 1.5;
}
textarea:focus, button:focus-visible, a:focus-visible {
  outline: 3px solid rgba(31, 74, 90, 0.35);
  outline-offset: 2px;
}
.hint { font-size: 0.9rem; color: var(--ink-muted); margin-top: var(--space-2); }
.actions { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-3); margin-top: var(--space-3); }
button, .button {
  display: inline-block;
  border: 0;
  border-radius: var(--radius-sm);
  background: var(--accent);
  color: var(--accent-ink);
  padding: 0.7rem 1.25rem;
  font: inherit;
  font-weight: 650;
  cursor: pointer;
  text-decoration: none;
}
button:hover, .button:hover { filter: brightness(1.08); }
.verdict {
  display: inline-block;
  border-radius: var(--radius-sm);
  padding: 0.35rem 0.75rem;
  font-family: var(--font-mono);
  font-size: 0.95rem;
  font-weight: 700;
  letter-spacing: 0.04em;
}
.verdict-SCAM { background: var(--danger-bg); color: var(--danger); border: 1px solid rgba(158, 36, 26, 0.35); }
.verdict-SUSPICIOUS { background: var(--warn-bg); color: var(--warn); border: 1px solid rgba(124, 81, 0, 0.35); }
.verdict-NO_RED_FLAGS { background: var(--ok-bg); color: var(--ok); border: 1px solid rgba(30, 90, 56, 0.35); }
.verdict-INSUFFICIENT { background: var(--neutral-bg); color: var(--neutral); border: 1px solid rgba(79, 74, 67, 0.3); }
.case-head { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-2); margin-bottom: var(--space-2); }
.case-meta { color: var(--ink-muted); font-size: 0.9rem; }
.summary { font-family: var(--font-serif); font-size: 1.25rem; margin: var(--space-2) 0 var(--space-3); }
.reasons { list-style: none; padding: 0; margin: 0; display: grid; gap: var(--space-2); }
.reason {
  border: 1px solid var(--line);
  border-left: 4px solid var(--line-strong);
  border-radius: var(--radius-sm);
  padding: var(--space-2) var(--space-3);
  background: #ffffff;
}
.reason-strong { border-left-color: var(--danger); }
.reason-medium { border-left-color: var(--warn); }
.reason-weak { border-left-color: var(--line-strong); }
.reason-head { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-2); }
.reason-label { font-weight: 650; }
.reason-detail { margin-top: 0.15rem; color: var(--ink); }
.tag {
  display: inline-block;
  border-radius: 999px;
  padding: 0.08rem 0.55rem;
  font-size: 0.75rem;
  font-weight: 700;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  background: var(--neutral-bg);
  color: var(--neutral);
}
.tag-strong { background: var(--danger-bg); color: var(--danger); }
.tag-medium { background: var(--warn-bg); color: var(--warn); }
.tag-weak { background: var(--neutral-bg); color: var(--neutral); }
.tag-info { background: var(--ok-bg); color: var(--ok); }
.check-id { font-family: var(--font-mono); font-size: 0.78rem; color: var(--ink-muted); }
table { width: 100%; border-collapse: collapse; font-size: 0.95rem; }
th, td { text-align: left; padding: 0.5rem 0.65rem; border-bottom: 1px solid var(--line); vertical-align: top; }
th { font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--ink-muted); }
.table-wrap { overflow-x: auto; }
.status-fired { color: var(--danger); font-weight: 650; }
.status-clear { color: var(--ok); font-weight: 650; }
.status-skipped, .status-error { color: var(--ink-muted); font-weight: 650; }
.message-box {
  margin: 0;
  padding: var(--space-3);
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  background: #ffffff;
  border: 1px solid var(--line);
  border-radius: var(--radius-sm);
  font-size: 0.92rem;
  line-height: 1.55;
}
.kv { display: grid; grid-template-columns: minmax(8rem, max-content) 1fr; gap: 0.35rem var(--space-3); margin: 0; }
.kv dt { color: var(--ink-muted); }
.kv dd { margin: 0; overflow-wrap: anywhere; }
.notice {
  border: 1px solid rgba(158, 36, 26, 0.35);
  background: var(--danger-bg);
  color: var(--danger);
  border-radius: var(--radius-sm);
  padding: var(--space-2) var(--space-3);
  margin: var(--space-2) 0;
}
.advice { margin: 0; padding-left: 1.2rem; }
.advice li { margin-bottom: 0.35rem; }
audio { width: 100%; max-width: 32rem; }
.empty { color: var(--ink-muted); font-style: italic; }
.site-footer {
  max-width: 860px;
  margin: 0 auto;
  padding: 0 var(--space-4) var(--space-5);
  color: var(--ink-muted);
  font-size: 0.88rem;
}
.snippet { max-width: 36ch; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
@media (max-width: 600px) {
  .site-header { padding: var(--space-2) var(--space-3); }
  main { padding: var(--space-4) var(--space-3); }
  .panel { padding: var(--space-3); }
  .kv { grid-template-columns: 1fr; }
}
"""

VERDICT_HINTS = {
    rules.SCAM: (
        "Several independent checks agree this message shows a known scam pattern."
    ),
    rules.SUSPICIOUS: (
        "At least one check raised a concern, but the evidence does not confirm a scam."
    ),
    rules.NO_RED_FLAGS: (
        "The checks we ran found no red flags. That is not a guarantee: verify "
        "through the official app or the number on your card."
    ),
    rules.INSUFFICIENT: (
        "There is not enough checkable evidence in this message to make a call."
    ),
}

SEVERITY_TAGS = {
    "strong": "strong",
    "medium": "medium",
    "weak": "weak",
    "info": "info",
}


def esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def verdict_badge(verdict: str) -> str:
    safe_verdict = verdict if verdict in rules.VERDICTS else rules.INSUFFICIENT
    return (
        f'<span class="verdict verdict-{esc(safe_verdict)}">'
        f"{esc(safe_verdict)}</span>"
    )


def page(title: str, body: str) -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)} · {esc(config.TITLE)}</title>
<style>{BASE_CSS}</style>
</head>
<body>
<header class="site-header">
  <a class="brand" href="/">{esc(config.TITLE)}</a>
  <nav aria-label="Primary">
    <a href="/">Check a message</a>
    <a href="/cases">Recent cases</a>
  </nav>
</header>
<main>
{body}
</main>
<footer class="site-footer">
  <p>{esc(config.TITLE)} gives a second opinion from deterministic checks over
  what a message contains. It does not click links in a browser, run scripts,
  or send credentials anywhere. <strong>NO_RED_FLAGS</strong> means none of the
  checks fired; it is not a guarantee. Never share passwords or one-time codes,
  and verify payment or account requests through the official app or the number
  on your card.</p>
</footer>
</body>
</html>
"""


def index_page() -> str:
    body = f"""
<h1>A second opinion before you tap.</h1>
<p class="lede">Paste a suspicious SMS, DM, or email. We check the links,
domains, brand claims, and what the sender is asking for, then show the
evidence behind the verdict.</p>
<section class="panel" aria-labelledby="paste-heading">
  <form method="post" action="/check">
    <label id="paste-heading" for="message">Message text</label>
    <textarea id="message" name="message" maxlength="{config.MAX_MESSAGE_CHARS}"
      required placeholder="Paste the full message, including any link. Do not include passwords or one-time codes."></textarea>
    <div class="actions">
      <button type="submit">Check this message</button>
      <span class="hint">We fetch at most three public links, without scripts or cookies.</span>
    </div>
  </form>
</section>
<h2>How to read a verdict</h2>
<div class="panel">
  <ul class="reasons">
    <li class="reason reason-strong"><div class="reason-head">{verdict_badge(rules.SCAM)}<span class="reason-label">Multiple checks confirm a scam pattern.</span></div></li>
    <li class="reason reason-medium"><div class="reason-head">{verdict_badge(rules.SUSPICIOUS)}<span class="reason-label">Something is off, but it is not confirmed.</span></div></li>
    <li class="reason"><div class="reason-head">{verdict_badge(rules.NO_RED_FLAGS)}<span class="reason-label">The checks ran and found no red flags. Still verify.</span></div></li>
    <li class="reason"><div class="reason-head">{verdict_badge(rules.INSUFFICIENT)}<span class="reason-label">Too little checkable evidence to judge.</span></div></li>
  </ul>
</div>
"""
    return page("Check a message", body)


def _render_reason(reason: dict[str, Any]) -> str:
    severity = str(reason.get("severity", "weak"))
    tag_class = SEVERITY_TAGS.get(severity, "weak")
    return f"""
    <li class="reason reason-{esc(tag_class)}">
      <div class="reason-head">
        <span class="tag tag-{esc(tag_class)}">{esc(severity)}</span>
        <span class="reason-label">{esc(reason.get("label", ""))}</span>
        <span class="check-id">{esc(reason.get("id", ""))}</span>
      </div>
      <div class="reason-detail">{esc(reason.get("detail", ""))}</div>
    </li>"""


def _render_checks(checks: list[dict[str, Any]]) -> str:
    if not checks:
        return '<p class="empty">No checks recorded for this case.</p>'
    rows = []
    for check in checks:
        status = str(check.get("status", "skipped"))
        rows.append(
            "<tr>"
            f'<td><span class="check-id">{esc(check.get("id", ""))}</span></td>'
            f"<td>{esc(check.get('name', ''))}</td>"
            f'<td class="status-{esc(status)}">{esc(status)}</td>'
            f"<td>{esc(check.get('detail', ''))}</td>"
            "</tr>"
        )
    return (
        '<div class="table-wrap"><table>'
        "<thead><tr><th>Check</th><th>What ran</th><th>Status</th><th>Result</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>"
    )


def _render_entities(case: dict[str, Any]) -> str:
    entities = case.get("entities") or {}
    rows = []
    labels = (
        ("urls", "Links"),
        ("phones", "Phone numbers"),
        ("amounts", "Amounts"),
        ("brands", "Brand claims"),
        ("ibans", "IBANs"),
    )
    for key, label in labels:
        values = entities.get(key) or []
        if values:
            rendered = ", ".join(f"<code>{esc(value)}</code>" for value in values)
        else:
            rendered = '<span class="empty">none found</span>'
        rows.append(f"<dt>{esc(label)}</dt><dd>{rendered}</dd>")

    asks = entities.get("asks") or []
    if asks:
        ask_text = "; ".join(
            f"{esc(ask.get('label', ''))} (<code>{esc(ask.get('evidence', ''))}</code>)"
            for ask in asks
        )
    else:
        ask_text = '<span class="empty">none found</span>'
    rows.append(f"<dt>Asks detected</dt><dd>{ask_text}</dd>")

    local_patterns = entities.get("local_patterns") or []
    if local_patterns:
        patterns_text = "; ".join(
            f"{esc(item.get('label', ''))} (<span class=\"check-id\">{esc(item.get('id', ''))}</span>)"
            for item in local_patterns
        )
    else:
        patterns_text = '<span class="empty">none matched</span>'
    rows.append(f"<dt>Local patterns</dt><dd>{patterns_text}</dd>")

    urgency = entities.get("urgency_matches") or []
    if urgency:
        urgency_text = ", ".join(f"<code>{esc(item)}</code>" for item in urgency)
    else:
        urgency_text = '<span class="empty">none found</span>'
    rows.append(f"<dt>Urgency phrases</dt><dd>{urgency_text}</dd>")
    return f'<dl class="kv">{"".join(rows)}</dl>'


def _render_url_details(case: dict[str, Any]) -> str:
    entities = case.get("entities") or {}
    details = entities.get("url_details") or []
    if not details:
        return '<p class="empty">No links were extracted from this message.</p>'
    rows = []
    for detail in details:
        registered = detail.get("rdap_registered") or "unknown"
        age = detail.get("rdap_age_days")
        age_text = "unknown" if age is None else f"{age} day(s)"
        fetch_status = detail.get("fetch_status")
        fetch_text = "not fetched" if fetch_status is None else f"HTTP {fetch_status}"
        lookalikes = detail.get("lookalike") or []
        if detail.get("blocked"):
            note = f"blocked: {detail.get('error') or 'non-public host'}"
        elif lookalikes:
            best = lookalikes[0]
            note = (
                f"lookalike of {best.get('brand')} ({best.get('official_domain')}), "
                f"distance {best.get('distance')}"
            )
        elif detail.get("error"):
            note = str(detail.get("error"))
        else:
            note = "no lookalike match"
        rows.append(
            "<tr>"
            f"<td><code>{esc(detail.get('url', ''))}</code></td>"
            f"<td>{esc(detail.get('host', ''))}</td>"
            f"<td>{esc(registered)}</td>"
            f"<td>{esc(age_text)}</td>"
            f"<td>{esc(fetch_text)}</td>"
            f"<td>{esc(note)}</td>"
            "</tr>"
        )
    return (
        '<div class="table-wrap"><table>'
        "<thead><tr><th>URL</th><th>Host</th><th>Registered (RDAP)</th>"
        "<th>Age</th><th>Fetch</th><th>Note</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>"
    )


def case_page(case: dict[str, Any], audio_available: bool = False) -> str:
    verdict = str(case.get("verdict", rules.INSUFFICIENT))
    reasons = case.get("reasons") or []
    if reasons:
        reasons_html = (
            '<ul class="reasons">'
            + "".join(_render_reason(reason) for reason in reasons)
            + "</ul>"
        )
    else:
        reasons_html = (
            '<p class="empty">No reasons were recorded. The verdict comes only '
            "from the checks listed below.</p>"
        )

    advice = case.get("advice") or []
    advice_html = ""
    if advice:
        advice_html = (
            '<h2>What to do next</h2><div class="panel"><ul class="advice">'
            + "".join(f"<li>{esc(item)}</li>" for item in advice)
            + "</ul></div>"
        )

    injection = case.get("injection") or {}
    injection_html = ""
    if injection.get("detected"):
        injection_html = (
            '<p class="notice"><strong>Instruction-like text was detected in '
            "the message and ignored.</strong> The model never sees it as an "
            "instruction, and it cannot change the verdict.</p>"
        )

    model = case.get("model") or {}
    if model.get("used"):
        model_html = (
            '<div class="panel"><dl class="kv">'
            f"<dt>Claimed sender</dt><dd>{esc(model.get('claimed_sender') or '—')}</dd>"
            f"<dt>Ask type</dt><dd>{esc(model.get('ask_type') or '—')}</dd>"
            '</dl><p class="hint">The model extracted only these two fields. '
            "It did not set the verdict and cannot add, remove, or contradict "
            "a reason.</p></div>"
        )
    else:
        error = model.get("error") or "model layer unavailable"
        model_html = (
            '<div class="panel"><p class="empty">Model extraction was not '
            "available for this case; the verdict and reasons come from the "
            "deterministic checks alone.</p>"
            f'<p class="hint">Model status: {esc(error)}</p></div>'
        )

    delivery = case.get("delivery") or {}
    box = delivery.get("box") or {}
    box_status = str(box.get("status", "pending"))
    if box_status == "archived":
        box_html = (
            f"Archived to Box as <code>case-{esc(case.get('id', ''))}.json</code>"
            + (
                f" (file <code>{esc(box.get('file_id', ''))}</code>)."
                if box.get("file_id")
                else "."
            )
        )
    elif box_status == "failed":
        box_html = (
            "Box archive failed for this case (non-fatal): "
            f"{esc(box.get('error') or 'unknown error')}"
        )
    else:
        box_html = "Box archive pending."

    audio = delivery.get("audio") or {}
    audio_status = str(audio.get("status", "pending"))
    if audio_available:
        audio_html = (
            f'<audio controls preload="none" src="/case/{esc(case.get("id", ""))}/audio.mp3">'
            "Your browser does not support audio playback. "
            f'<a href="/case/{esc(case.get("id", ""))}/audio.mp3">Download the audio</a>.'
            "</audio>"
        )
        if audio_status == "failed":
            audio_html += (
                '<p class="hint">Audio status: failed (non-fatal): '
                f"{esc(audio.get('error') or 'unknown error')}</p>"
            )
    elif audio_status == "failed":
        audio_html = (
            '<p class="empty">Audio is unavailable for this case (non-fatal).</p>'
            f'<p class="hint">Audio status: failed: {esc(audio.get("error") or "unknown error")}</p>'
        )
    else:
        audio_html = '<p class="empty">Audio has not been generated yet.</p>'

    body = f"""
<div class="case-head">
  {verdict_badge(verdict)}
  <span class="case-meta">Case <code>{esc(case.get("id", ""))}</code> · {esc(case.get("created_at", ""))}</span>
</div>
<p class="summary">{esc(case.get("summary", ""))}</p>
<p class="hint">{esc(VERDICT_HINTS.get(verdict, VERDICT_HINTS[rules.INSUFFICIENT]))}</p>
{injection_html}

<h2>Reasons</h2>
<div class="panel">{reasons_html}</div>

{advice_html}

<h2>Model extraction (non-binding)</h2>
{model_html}

<h2>Listen</h2>
<div class="panel">{audio_html}<p class="hint">{box_html}</p></div>

<h2>Checks run</h2>
<div class="panel">{_render_checks(case.get("checks_run") or [])}</div>

<h2>What we extracted</h2>
<div class="panel">{_render_entities(case)}</div>

<h2>Link details</h2>
<div class="panel">{_render_url_details(case)}</div>

<h2>The message</h2>
<div class="panel"><pre class="message-box">{esc(case.get("message", ""))}</pre></div>

<p class="hint"><a href="/">Check another message</a> · <a href="/cases">All recent cases</a></p>
"""
    return page(f"Case {case.get('id', '')}", body)


def cases_page(cases: list[dict[str, Any]]) -> str:
    if cases:
        rows = []
        for case in cases:
            rows.append(
                "<tr>"
                f'<td><a href="/case/{esc(case["id"])}"><code>{esc(case["id"])}</code></a></td>'
                f"<td>{verdict_badge(str(case.get('verdict', '')))}</td>"
                f'<td class="snippet">{esc(case.get("message", ""))}</td>'
                f"<td>{esc(case.get('created_at', ''))}</td>"
                "</tr>"
            )
        content = (
            '<div class="panel"><div class="table-wrap"><table>'
            "<thead><tr><th>Case</th><th>Verdict</th><th>Message</th><th>Created (UTC)</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table></div></div>"
        )
    else:
        content = (
            '<div class="panel"><p class="empty">No cases recorded yet.</p>'
            '<p><a class="button" href="/">Check a message</a></p></div>'
        )
    body = f"<h1>Recent cases</h1>{content}"
    return page("Recent cases", body)


def error_page(title: str, message: str) -> str:
    body = (
        f"<h1>{esc(title)}</h1>"
        f'<div class="panel"><p>{esc(message)}</p>'
        '<p><a class="button" href="/">Check a message</a></p></div>'
    )
    return page(title, body)
