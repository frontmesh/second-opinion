"""Deterministic verdict rules for Second Opinion.

The verdict, reasons, and checks list are computed only from deterministic
signals. Model output can never add, remove, or contradict a reason.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

import config
import patterns
import signals

SCAM = "SCAM"
SUSPICIOUS = "SUSPICIOUS"
NO_RED_FLAGS = "NO_RED_FLAGS"
INSUFFICIENT = "INSUFFICIENT"

VERDICTS = (SCAM, SUSPICIOUS, NO_RED_FLAGS, INSUFFICIENT)

WEIGHTS = {"strong": 3, "medium": 2, "weak": 1}
SCAM_THRESHOLD = 6
SCAM_MIN_FAMILIES = 2
LINK_DOMAIN_FAMILIES = {
    "brand_mismatch",
    "lookalike",
    "domain_age",
    "url_unsafe",
}

ADVICE = {
    SCAM: [
        "Do not pay, reply, or open any link in this message.",
        "Report it to the organisation it claims to be from, using the official app or the number on your card.",
        "If you already paid or shared details, contact your bank now and change any shared password or code.",
    ],
    SUSPICIOUS: [
        "Do not send money, account details, or codes yet.",
        "Verify the request independently through the organisation's official app, website, or the number on your card.",
        "If someone claims to be family or a colleague, call the number you already have saved for them.",
    ],
    NO_RED_FLAGS: [
        "No red flags fired, but this is not a guarantee.",
        "If the message asks for money or account access, verify it through the official app or the number on your card.",
    ],
    INSUFFICIENT: [
        "There was too little checkable detail in this message to judge it.",
        "If it asks for money, account details, or a code, treat it with caution and verify through the official app or the number on your card.",
    ],
}


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (value or "").lower()).strip("-") or "unknown"


def _age_text(age_days: int) -> str:
    if age_days <= 0:
        return "less than 1 day"
    if age_days == 1:
        return "1 day"
    return f"{age_days} days"


def _short_error(exc: BaseException | str) -> str:
    text = str(exc) if isinstance(exc, BaseException) else str(exc)
    return re.sub(r"\s+", " ", text).strip()[:240]


def _clean_extracted(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("model values must be strings or null")
    cleaned = re.sub(r"\s+", " ", value).strip()[:100]
    return cleaned or None


def analyze(
    message: str,
    *,
    now: datetime | None = None,
    evidence: dict[str, Any] | None = None,
    pinecone_search=None,
    model_extract=None,
) -> dict[str, Any]:
    """Run deterministic checks and return the analysis document."""
    moment = now or datetime.now(timezone.utc)
    if evidence is None:
        evidence = signals.build_evidence(message, now=moment)

    reasons: list[dict[str, str]] = []
    checks: list[dict[str, str]] = []
    families: dict[str, int] = {}

    def add_check(check_id: str, name: str, status: str, detail: str) -> None:
        checks.append(
            {
                "id": check_id,
                "name": name,
                "status": status,
                "detail": detail[:500],
            }
        )

    def add_reason(
        check_id: str,
        family: str,
        label: str,
        detail: str,
        severity: str,
    ) -> None:
        reasons.append(
            {
                "id": check_id,
                "label": label,
                "detail": detail[:500],
                "severity": severity,
            }
        )
        families[family] = max(families.get(family, 0), WEIGHTS[severity])

    entities = evidence.get("entities") or {}
    urls = evidence.get("urls") or []
    brand_claims = evidence.get("brand_claims") or []
    asks = evidence.get("asks") or []
    injection = evidence.get("injection") or {"detected": False, "matches": []}
    urgency = evidence.get("urgency") or {"detected": False, "matches": []}

    add_check(
        "extract.entities",
        "Extract URLs, phones, amounts, brands, and IBANs",
        "clear",
        (
            f"Found {len(entities.get('urls') or [])} URL(s), "
            f"{len(entities.get('phones') or [])} phone(s), "
            f"{len(entities.get('amounts') or [])} amount(s), "
            f"{len(entities.get('brands') or [])} brand claim(s), "
            f"{len(entities.get('ibans') or [])} IBAN(s)."
        ),
    )

    # ------------------------------------------------------------------ URLs
    for entry in urls:
        index = entry.get("index", 1)
        host = entry.get("host") or "unknown"
        raw_url = entry.get("raw", "")
        prefix = f"url[{index}]"
        valid = bool(entry.get("valid"))
        dns_result = entry.get("dns") or {}
        fetch_result = entry.get("fetch")
        rdap_result = entry.get("rdap")
        lookalikes = entry.get("lookalike") or []
        dns_ok = bool(dns_result.get("ok"))
        dns_public = bool(dns_result.get("public"))
        safety_clear = valid and dns_ok and dns_public

        # Safety + DNS. The safety check is what rejects private, loopback,
        # link-local, CGNAT, metadata, and malformed URLs.
        if not valid:
            safety_detail = f"{raw_url} rejected: {entry.get('error') or 'invalid URL'}"
            add_check(
                f"{prefix}.safety", "Link safety", "fired", safety_detail
            )
            add_reason(
                f"{prefix}.safety",
                "url_unsafe",
                "Link points to an invalid or non-public address",
                safety_detail,
                "medium",
            )
            add_check(
                f"{prefix}.dns", "DNS lookup", "skipped",
                "URL was rejected before DNS lookup.",
            )
        elif not dns_ok:
            dns_detail = f"could not resolve {host}: {dns_result.get('error') or 'unknown error'}"
            add_check(f"{prefix}.safety", "Link safety", "error", dns_detail)
            add_check(f"{prefix}.dns", "DNS lookup", "error", dns_detail)
        elif not dns_public:
            addresses = ", ".join(dns_result.get("addresses") or []) or "unknown"
            safety_detail = f"{host} resolves to a non-public address: {addresses}"
            add_check(f"{prefix}.safety", "Link safety", "fired", safety_detail)
            add_reason(
                f"{prefix}.safety",
                "url_unsafe",
                "Link points to an invalid or non-public address",
                safety_detail,
                "medium",
            )
            add_check(f"{prefix}.dns", "DNS lookup", "fired", safety_detail)
        else:
            addresses = ", ".join(dns_result.get("addresses") or [])
            add_check(
                f"{prefix}.safety", "Link safety", "clear",
                f"public http(s) URL on {host} (resolved to {addresses})",
            )
            add_check(
                f"{prefix}.dns", "DNS lookup", "clear",
                f"{host} resolved to {addresses}",
            )

        # Bounded fetch
        if not safety_clear:
            add_check(
                f"{prefix}.fetch", "Bounded link fetch", "skipped",
                "Not fetched because the link safety check did not pass.",
            )
        elif not isinstance(fetch_result, dict):
            add_check(
                f"{prefix}.fetch", "Bounded link fetch", "error",
                "No fetch result was recorded.",
            )
        elif fetch_result.get("ok"):
            status_code = fetch_result.get("status")
            is_2xx = isinstance(status_code, int) and 200 <= status_code < 300
            title = fetch_result.get("title") or ""
            parts = [
                f"HTTP {status_code} from {fetch_result.get('final_url')}",
                f"{fetch_result.get('redirects', 0)} redirect(s)",
                f"{fetch_result.get('bytes', 0)} byte(s)",
            ]
            if fetch_result.get("truncated"):
                parts.append("truncated at size cap")
            if title:
                parts.append(f'title "{title}"')
            if not is_2xx:
                parts.append("non-2xx response treated as unknown, not a clear check")
            add_check(
                f"{prefix}.fetch",
                "Bounded link fetch",
                "clear" if is_2xx else "info",
                ", ".join(parts),
            )
        else:
            add_check(
                f"{prefix}.fetch", "Bounded link fetch", "error",
                f"fetch failed: {fetch_result.get('error') or 'unknown error'}",
            )

        # RDAP domain age
        if entry.get("is_ip"):
            add_check(
                f"{prefix}.rdap", "RDAP domain age", "skipped",
                "IP address has no domain registration record.",
            )
        elif not valid:
            add_check(
                f"{prefix}.rdap", "RDAP domain age", "skipped",
                "URL was rejected before the RDAP lookup.",
            )
        elif not isinstance(rdap_result, dict) or not rdap_result.get("ok"):
            error = (
                rdap_result.get("error")
                if isinstance(rdap_result, dict)
                else "no RDAP result"
            )
            add_check(
                f"{prefix}.rdap", "RDAP domain age", "error",
                f"RDAP lookup for {host} failed: {error or 'unknown error'}",
            )
        else:
            domain = rdap_result.get("domain") or host
            registered = rdap_result.get("registered") or "unknown date"
            age_days = int(rdap_result.get("age_days") or 0)
            age_text = _age_text(age_days)
            if age_days < config.RDAP_YOUNG_STRONG_DAYS:
                detail = (
                    f"{domain} was registered on {registered}, {age_text} before "
                    f"this check (threshold: under {config.RDAP_YOUNG_STRONG_DAYS} days)."
                )
                add_check(f"{prefix}.rdap", "RDAP domain age", "fired", detail)
                add_reason(
                    f"{prefix}.rdap",
                    "domain_age",
                    "Domain was registered very recently",
                    detail,
                    "strong",
                )
            elif age_days < config.RDAP_YOUNG_WEAK_DAYS:
                detail = (
                    f"{domain} was registered on {registered}, {age_text} before "
                    f"this check (threshold: under {config.RDAP_YOUNG_WEAK_DAYS} days)."
                )
                add_check(f"{prefix}.rdap", "RDAP domain age", "fired", detail)
                add_reason(
                    f"{prefix}.rdap",
                    "domain_age",
                    "Domain is relatively new",
                    detail,
                    "weak",
                )
            else:
                detail = (
                    f"{domain} was registered on {registered}, {age_text} ago."
                )
                add_check(f"{prefix}.rdap", "RDAP domain age", "clear", detail)

        # Lookalike domains
        if entry.get("is_ip") or not valid:
            add_check(
                f"{prefix}.lookalike", "Lookalike domain", "skipped",
                "No domain name to compare.",
            )
        elif lookalikes:
            best = lookalikes[0]
            detail = (
                f'"{best.get("domain")}" is edit distance {best.get("distance")} '
                f'from the official {best.get("brand")} domain '
                f'"{best.get("official_domain")}".'
            )
            add_check(f"{prefix}.lookalike", "Lookalike domain", "fired", detail)
            add_reason(
                f"{prefix}.lookalike",
                "lookalike",
                "Link uses a domain that looks like an official one",
                detail,
                "strong",
            )
        else:
            registrable = entry.get("registrable_domain") or host
            add_check(
                f"{prefix}.lookalike", "Lookalike domain", "clear",
                f'no domain at edit distance 1-2 from "{registrable}"',
            )

    # ---------------------------------------------------------- Brand claims
    for claim in brand_claims:
        brand = str(claim.get("brand") or "")
        check_id = f"brand.claim.{_slug(brand)}"
        hosts = claim.get("hosts") or []
        matched_hosts = claim.get("matched_hosts") or []
        official = ", ".join(claim.get("official_domains") or [])
        if not hosts:
            add_check(
                check_id, f"Brand claim ({brand})", "skipped",
                f"Message claims {brand}, but it contains no link to compare.",
            )
        elif matched_hosts:
            add_check(
                check_id, f"Brand claim ({brand})", "clear",
                f"Claims {brand} and links to official host {', '.join(matched_hosts)}.",
            )
        else:
            detail = (
                f"Claims {brand} but links to {', '.join(hosts)}; "
                f"official domain(s): {official}."
            )
            add_check(check_id, f"Brand claim ({brand})", "fired", detail)
            add_reason(
                check_id,
                "brand_mismatch",
                "Brand claim does not match the link",
                detail,
                "strong",
            )

    # ----------------------------------------------------- Payment / credential
    if asks:
        max_severity = "strong" if any(a.get("severity") == "strong" for a in asks) else "medium"
        detail = "; ".join(
            f"{a.get('label')}: \"{a.get('evidence')}\"" for a in asks
        )
        add_check(
            "ask.credential_payment",
            "Payment, credential, gift-card, and crypto asks",
            "fired",
            detail,
        )
        add_reason(
            "ask.credential_payment",
            "ask",
            "Asks for payment, credentials, or sensitive details",
            detail,
            max_severity,
        )
    else:
        add_check(
            "ask.credential_payment",
            "Payment, credential, gift-card, and crypto asks",
            "clear",
            "No payment, credential, gift-card, or crypto request detected.",
        )

    # ---------------------------------------------------------- Local patterns
    local_matches = patterns.match_local_patterns(message)
    if local_matches:
        max_severity = "medium"
        detail_parts = []
        for match in local_matches:
            if WEIGHTS.get(match.get("severity", "medium"), 0) > WEIGHTS[max_severity]:
                max_severity = match.get("severity", "medium")
            terms = ", ".join(match.get("evidence") or [])
            detail_parts.append(f"{match.get('label')} (terms: {terms})")
        detail = "Local pattern match: " + "; ".join(detail_parts)
        reason_detail = (
            "Matches a known scam script: "
            + ", ".join(f'"{match.get("label")}"' for match in local_matches)
            + "."
        )
        add_check("pattern.local", "Local scam pattern", "fired", detail)
        add_reason(
            "pattern.local",
            "scam_pattern",
            "Matches a known scam script",
            reason_detail,
            max_severity,
        )
    else:
        add_check(
            "pattern.local", "Local scam pattern", "clear",
            "No local scam pattern matched.",
        )

    # ---------------------------------------------------------------- Pinecone
    if pinecone_search is None:
        add_check(
            "pattern.pinecone", "Pinecone scam-pattern match", "skipped",
            "Pinecone was not queried for this run.",
        )
    else:
        try:
            matches = pinecone_search(message)
            if not isinstance(matches, list):
                raise ValueError("Pinecone search returned a non-list result")
        except Exception as exc:  # noqa: BLE001 - connector failures are non-fatal
            add_check(
                "pattern.pinecone", "Pinecone scam-pattern match", "error",
                f"Pinecone query failed: {_short_error(exc)}",
            )
        else:
            scored: list[dict[str, Any]] = []
            for match in matches:
                if not isinstance(match, dict):
                    continue
                try:
                    score_value = float(match.get("score", 0.0))
                except (TypeError, ValueError):
                    continue
                scored.append({**match, "score": score_value})
            scored.sort(key=lambda item: item["score"], reverse=True)
            if not scored:
                add_check(
                    "pattern.pinecone", "Pinecone scam-pattern match", "clear",
                    "Pinecone returned no matches.",
                )
            else:
                top = scored[0]
                top_score = float(top["score"])
                label = str(top.get("label") or top.get("id") or "unknown pattern")
                pattern_id = str(top.get("id") or "")
                if top_score >= config.PINECONE_SIGNAL_SCORE:
                    severity = (
                        "medium"
                        if top_score >= config.PINECONE_STRONG_SCORE
                        else "weak"
                    )
                    detail = (
                        f'Pinecone matched "{label}" ({pattern_id}) with '
                        f"similarity {top_score:.2f} "
                        f"(threshold {config.PINECONE_SIGNAL_SCORE:.2f})."
                    )
                    add_check(
                        "pattern.pinecone", "Pinecone scam-pattern match",
                        "fired", detail,
                    )
                    add_reason(
                        "pattern.pinecone",
                        "scam_pattern",
                        "Similar to a known scam pattern",
                        f'Looks like a known scam script: "{label}".',
                        severity,
                    )
                else:
                    add_check(
                        "pattern.pinecone", "Pinecone scam-pattern match",
                        "clear",
                        (
                            f'Top match "{label}" scored {top_score:.2f}, below '
                            f"threshold {config.PINECONE_SIGNAL_SCORE:.2f}."
                        ),
                    )

    # --------------------------------------------------------------- Injection
    injection_matches = injection.get("matches") or []
    if injection.get("detected"):
        detail = "Detected instruction-override text: " + "; ".join(
            f'"{match}"' for match in injection_matches
        )
        add_check("injection.override", "Instruction-override attempt", "fired", detail)
        add_reason(
            "injection.override",
            "injection",
            "Message tries to instruct the analyzer",
            detail,
            "medium",
        )
    else:
        add_check(
            "injection.override", "Instruction-override attempt", "clear",
            "No instruction-override text detected.",
        )

    # ----------------------------------------------------------------- Urgency
    urgency_matches = urgency.get("matches") or []
    if urgency.get("detected"):
        detail = "Urgency or threat phrases: " + "; ".join(
            f'"{match}"' for match in urgency_matches
        )
        add_check("urgency.language", "Urgent or threatening language", "fired", detail)
        add_reason(
            "urgency.language",
            "urgency",
            "Uses urgent or threatening language",
            detail,
            "weak",
        )
    else:
        add_check(
            "urgency.language", "Urgent or threatening language", "clear",
            "No urgent or threatening language detected.",
        )

    # ------------------------------------------------------------- Model layer
    model_result: dict[str, Any] = {
        "used": False,
        "claimed_sender": None,
        "ask_type": None,
        "error": "",
    }
    if model_extract is None:
        model_result["error"] = "model layer was not run"
        add_check(
            "model.extract", "Model field extraction", "skipped",
            "Model layer was not run.",
        )
    else:
        try:
            raw_claim = model_extract(message)
            if not isinstance(raw_claim, dict):
                raise ValueError("model output was not an object")
            claimed_sender = _clean_extracted(raw_claim.get("claimed_sender"))
            ask_type = _clean_extracted(raw_claim.get("ask_type"))
            model_result = {
                "used": True,
                "claimed_sender": claimed_sender,
                "ask_type": ask_type,
                "error": "",
            }
            add_check(
                "model.extract", "Model field extraction", "clear",
                f"claimed_sender={claimed_sender!r}, ask_type={ask_type!r}",
            )
        except Exception as exc:  # noqa: BLE001 - model failures are non-fatal
            error_text = f"{type(exc).__name__}: {_short_error(exc)}"
            model_result = {
                "used": False,
                "claimed_sender": None,
                "ask_type": None,
                "error": error_text,
            }
            add_check(
                "model.extract", "Model field extraction", "error",
                f"Model extraction failed: {error_text}",
            )

    # --------------------------------------------------------------- Verdict
    score = sum(families.values())
    verified = False
    for entry in urls:
        if not entry.get("valid"):
            continue
        if (entry.get("rdap") or {}).get("ok") or (entry.get("fetch") or {}).get("ok"):
            verified = True
    for claim in brand_claims:
        if claim.get("matched_hosts"):
            verified = True

    official_brand_match = any(
        claim.get("matched_hosts") for claim in brand_claims
    )
    false_positive_guard = official_brand_match and not (
        LINK_DOMAIN_FAMILIES & set(families)
    )

    if score >= SCAM_THRESHOLD and len(families) >= SCAM_MIN_FAMILIES:
        verdict = SCAM
    elif score > 0:
        verdict = SUSPICIOUS
    elif verified:
        verdict = NO_RED_FLAGS
    else:
        verdict = INSUFFICIENT

    if false_positive_guard and verdict == SCAM:
        verdict = SUSPICIOUS

    reasons.sort(key=lambda item: -WEIGHTS[item["severity"]])
    top_labels = [reason["label"] for reason in reasons[:3]]
    if verdict == SCAM:
        summary = (
            "Several checks agree this message is a scam: "
            + "; ".join(top_labels)
            + "."
        )
    elif verdict == SUSPICIOUS:
        summary = (
            "Some checks raised a concern, but the evidence does not confirm a scam: "
            + "; ".join(top_labels[:2])
            + "."
        )
    elif verdict == NO_RED_FLAGS:
        summary = "The checks ran and found no red flags. This is not a guarantee."
    else:
        summary = (
            "There is not enough checkable evidence in this message to make a call. "
            "Nothing checkable was found, or the checks could not complete."
        )

    advice = list(ADVICE[verdict])
    if injection.get("detected"):
        advice.append(
            "The message contains text aimed at manipulating automated checkers; "
            "treat that as an additional red flag."
        )

    entities_out = {
        "urls": list(entities.get("urls") or []),
        "phones": list(entities.get("phones") or []),
        "amounts": list(entities.get("amounts") or []),
        "brands": list(entities.get("brands") or []),
        "ibans": list(entities.get("ibans") or []),
        "asks": [
            {
                "kind": a.get("kind", ""),
                "label": a.get("label", ""),
                "severity": a.get("severity", ""),
                "evidence": a.get("evidence", ""),
            }
            for a in asks
        ],
        "local_patterns": [
            {
                "id": m.get("id", ""),
                "label": m.get("label", ""),
                "severity": m.get("severity", ""),
            }
            for m in local_matches
        ],
        "injection_matches": list(injection_matches),
        "urgency_matches": list(urgency_matches),
        "url_details": [
            {
                "url": entry.get("raw", ""),
                "host": entry.get("host", ""),
                "registrable_domain": entry.get("registrable_domain", ""),
                "valid": bool(entry.get("valid")),
                "blocked": (not entry.get("valid"))
                or (
                    bool((entry.get("dns") or {}).get("ok"))
                    and not bool((entry.get("dns") or {}).get("public"))
                ),
                "error": entry.get("error", ""),
                "dns_addresses": list((entry.get("dns") or {}).get("addresses") or []),
                "rdap_registered": (entry.get("rdap") or {}).get("registered"),
                "rdap_age_days": (entry.get("rdap") or {}).get("age_days"),
                "fetch_status": (entry.get("fetch") or {}).get("status"),
                "lookalike": list(entry.get("lookalike") or []),
            }
            for entry in urls
        ],
    }

    return {
        "verdict": verdict,
        "summary": summary,
        "advice": advice,
        "reasons": reasons,
        "checks_run": checks,
        "entities": entities_out,
        "injection": {
            "detected": bool(injection.get("detected")),
            "matches": list(injection_matches),
            "note": (
                "Instruction-like text was detected and ignored."
                if injection.get("detected")
                else ""
            ),
        },
        "model": model_result,
        "engine": "deterministic-v2",
        "score": score,
        "families": sorted(families),
        "verified": verified,
    }
