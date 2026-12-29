"""Signal extraction and hardened network checks for Second Opinion.

Extraction functions are pure. Network access is limited to the three
functions named for it: ``dns_lookup``, ``fetch_url`` (through ``_http_get``),
and ``rdap_lookup``.
"""

from __future__ import annotations

import html
import http.client
import ipaddress
import json
import queue
import re
import socket
import ssl
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Callable

import config

# ---------------------------------------------------------------------------
# Official brands and domains (used for brand-claim mismatch and lookalikes)
# ---------------------------------------------------------------------------

OFFICIAL_BRANDS: dict[str, dict[str, Any]] = {
    "ING": {"aliases": [r"\bing\b"], "domains": ["ing.nl", "ing.com"]},
    "Rabobank": {"aliases": [r"\brabobank\b"], "domains": ["rabobank.nl", "rabobank.com"]},
    "ABN AMRO": {"aliases": [r"\babn\s*amro\b", r"\babnamro\b"], "domains": ["abnamro.nl", "abnamro.com"]},
    "PostNL": {"aliases": [r"\bpostnl\b"], "domains": ["postnl.nl", "postnl.com", "postnl.be"]},
    "DHL": {"aliases": [r"\bdhl\b"], "domains": ["dhl.com", "dhl.nl"]},
    "USPS": {"aliases": [r"\busps\b"], "domains": ["usps.com"]},
    "PayPal": {"aliases": [r"\bpaypal\b"], "domains": ["paypal.com", "paypal.me"]},
    "iDEAL": {"aliases": [r"\biDEAL\b", r"\bIDEAL\b"], "domains": ["ideal.nl"], "case_sensitive": True},
    "DigiD": {"aliases": [r"\bdigid\b"], "domains": ["digid.nl"]},
    "Belastingdienst": {"aliases": [r"\bbelastingdienst\b"], "domains": ["belastingdienst.nl"]},
    "CJIB": {"aliases": [r"\bcjib\b"], "domains": ["cjib.nl"]},
    "bol": {"aliases": [r"\bbol\.com\b", r"\bBol\b"], "domains": ["bol.com"], "case_sensitive": True},
    "Marktplaats": {"aliases": [r"\bmarktplaats\b"], "domains": ["marktplaats.nl"]},
    "NS": {"aliases": [r"\bNS\b", r"\bnederlandse\s+spoorwegen\b"], "domains": ["ns.nl"], "case_sensitive": True},
    "KPN": {"aliases": [r"\bkpn\b"], "domains": ["kpn.com", "kpn.nl"]},
    "Ziggo": {"aliases": [r"\bziggo\b"], "domains": ["ziggo.nl"]},
    "Stripe": {"aliases": [r"\bstripe\b"], "domains": ["stripe.com"]},
    "Amazon": {"aliases": [r"\bamazon\b"], "domains": ["amazon.com", "amazon.nl", "amazon.de"]},
    "Microsoft": {"aliases": [r"\bmicrosoft\b"], "domains": ["microsoft.com"]},
    "Apple": {"aliases": [r"\bapple\b"], "domains": ["apple.com"]},
    "Google": {"aliases": [r"\bgoogle\b"], "domains": ["google.com"]},
    "Netflix": {"aliases": [r"\bnetflix\b"], "domains": ["netflix.com"]},
    "UPS": {"aliases": [r"\bups\b"], "domains": ["ups.com"]},
    "FedEx": {"aliases": [r"\bfedex\b"], "domains": ["fedex.com"]},
    "KvK": {"aliases": [r"\bkvk\b"], "domains": ["kvk.nl"]},
    "UWV": {"aliases": [r"\buwv\b"], "domains": ["uwv.nl"]},
    "RDW": {"aliases": [r"\brdw\b"], "domains": ["rdw.nl"]},
}

PUBLIC_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
    "com.au", "net.au", "org.au", "edu.au",
    "co.nz", "net.nz", "org.nz",
    "com.br", "com.mx", "com.ar", "com.co",
    "co.jp", "ne.jp", "or.jp",
    "co.za", "co.ke", "com.ng",
    "com.tr", "co.il", "com.sg", "com.hk", "com.tw", "co.kr",
    "co.in", "net.in", "org.in", "com.pl", "com.ua", "com.es",
    "com.fr", "co.id", "com.my", "com.ph", "com.vn",
    "com.pk", "com.bd", "com.sa", "com.eg",
}

# ---------------------------------------------------------------------------
# Pure extraction
# ---------------------------------------------------------------------------

URL_RE = re.compile(r"https?://[^\s<>\"'`]+", re.IGNORECASE)
_URL_TRAILING = ".,;:!?)]}»”’'\""
_PHONE_CANDIDATE_RE = re.compile(r"(?<![\w+])(?:\+|00)?\d[\d\s().-]{7,22}\d(?!\w)")
_AMOUNT_RE = re.compile(
    r"(?:[€$£¥]\s?\d(?:[\d.,]*\d)?"
    r"|\b\d(?:[\d.,]*\d)?\s?(?:euros?|eur|usd|dollars?|gbp|pounds?)\b)",
    re.IGNORECASE,
)
_IBAN_COMPACT_RE = re.compile(
    r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}[A-Z0-9]{11,30}(?![A-Za-z0-9])", re.IGNORECASE
)
_IBAN_GROUPED_RE = re.compile(
    r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?:[ \t][A-Z0-9]{2,4}){2,7}(?![A-Za-z0-9])",
    re.IGNORECASE,
)


def extract_urls(message: str, limit: int | None = None) -> list[str]:
    """Extract up to ``limit`` unique http/https URLs, in order."""
    max_urls = config.MAX_URLS if limit is None else limit
    urls: list[str] = []
    seen: set[str] = set()
    for match in URL_RE.finditer(message or ""):
        raw = match.group(0).rstrip(_URL_TRAILING)
        if not raw:
            continue
        if raw.lower() in seen:
            continue
        seen.add(raw.lower())
        if len(raw) > 2048:
            continue
        urls.append(raw)
        if len(urls) >= max_urls:
            break
    return urls


def extract_phones(message: str) -> list[str]:
    phones: list[str] = []
    seen: set[str] = set()
    for match in _PHONE_CANDIDATE_RE.finditer(message or ""):
        raw = match.group(0).strip().strip(".-")
        digits = re.sub(r"\D", "", raw)
        if not (9 <= len(digits) <= 15):
            continue
        if digits in seen:
            continue
        seen.add(digits)
        phones.append(re.sub(r"\s+", " ", raw))
        if len(phones) >= 10:
            break
    return phones


def extract_amounts(message: str) -> list[str]:
    amounts: list[str] = []
    seen: set[str] = set()
    for match in _AMOUNT_RE.finditer(message or ""):
        raw = re.sub(r"\s+", " ", match.group(0).strip())
        if raw in seen:
            continue
        seen.add(raw)
        amounts.append(raw)
    return amounts


def extract_brands(message: str) -> list[str]:
    brands: list[str] = []
    for brand, spec in OFFICIAL_BRANDS.items():
        flags = 0 if spec.get("case_sensitive") else re.IGNORECASE
        for alias in spec["aliases"]:
            if re.search(alias, message or "", flags):
                brands.append(brand)
                break
    return brands


def valid_iban(candidate: str) -> bool:
    compact = re.sub(r"\s+", "", candidate or "").upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", compact):
        return False
    rearranged = compact[4:] + compact[:4]
    digits = []
    for char in rearranged:
        if char.isalpha():
            digits.append(str(ord(char) - 55))
        elif char.isdigit():
            digits.append(char)
        else:
            return False
    try:
        return int("".join(digits)) % 97 == 1
    except ValueError:
        return False


def extract_ibans(message: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    candidates: list[str] = []
    text = message or ""
    candidates.extend(m.group(0) for m in _IBAN_COMPACT_RE.finditer(text))
    candidates.extend(m.group(0) for m in _IBAN_GROUPED_RE.finditer(text))
    candidates.sort(key=lambda item: text.find(item))
    for candidate in candidates:
        compact = re.sub(r"\s+", "", candidate).upper()
        if compact in seen:
            continue
        if valid_iban(compact):
            seen.add(compact)
            found.append(compact)
    return found


def _clean_evidence(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip())[:80]


ASK_RULES: list[dict[str, Any]] = [
    {
        "kind": "bank_details",
        "label": "Asks to update or verify bank details",
        "severity": "strong",
        "patterns": [
            r"\b(?:update|confirm|verify|validate|change|provide|enter|send)\b.{0,30}\b(?:bank\s+details|bank\s+account|bankgegevens|rekeninggegevens|rekeningnummer|iban|sort\s+code|routing\s+number)\b",
            r"\b(?:bank\s+details|bankgegevens|rekeninggegevens)\b.{0,30}\b(?:update|confirm|verify|expired|missing|invalid|could\s+not\s+be\s+verified)\b",
            r"\b(?:update|verify|confirm)\s+(?:your\s+)?(?:payment|billing|payout)\s+(?:details|information|method)\b",
            r"\b(?:werk|update|bevestig|verifieer)\b.{0,25}\b(?:bankgegevens|rekeninggegevens|rekeningnummer)\b",
        ],
    },
    {
        "kind": "credentials",
        "label": "Asks for login, password, card, or verification details",
        "severity": "strong",
        "patterns": [
            r"\b(?:password|passcode|wachtwoord|pincode|pin\s*code)\b",
            r"\b(?:cvv|cvc|card\s+number|credit\s+card\s+number|debit\s+card\s+number|full\s+card\s+details)\b",
            r"\b(?:one[-\s]?time\s+(?:code|password|pin)|verification\s+code|security\s+code|sms\s+code|otp|2fa\s+code|login\s+code)\b",
            r"\b(?:verify|confirm|validate)\s+(?:your\s+)?(?:account|identity|login|details)\b",
            r"\b(?:log\s*in|login|sign\s*in|inloggen)\s+(?:here|now|to\s+(?:verify|confirm|unlock|restore))\b",
            r"\b(?:share|send|tell|give)\b.{0,25}\b(?:code|password|pin|cvv|otp)\b",
            r"\b(?:wachtwoord|inloggegevens|beveiligingscode|verificatiecode)\b",
            r"\b(?:verifieer|bevestig)\s+(?:je\s+)?(?:account|identiteit|gegevens)\b",
        ],
    },
    {
        "kind": "gift_card",
        "label": "Asks for gift cards or vouchers",
        "severity": "strong",
        "patterns": [
            r"\b(?:gift\s*cards?|cadeaukaarten?|itunes\s+cards?|steam\s+cards?|google\s+play\s+cards?|amazon\s+cards?|vouchers?|waardebonnen?)\b",
        ],
    },
    {
        "kind": "crypto",
        "label": "Mentions cryptocurrency or wallet details",
        "severity": "strong",
        "patterns": [
            r"\b(?:bitcoin|btc|usdt|tether|ethereum|crypto|cryptocurrency|wallet\s+address|seed\s+phrase|recovery\s+phrase|memecoin)\b",
        ],
    },
    {
        "kind": "payment",
        "label": "Asks for a payment, fee, or money transfer",
        "severity": "medium",
        "patterns": [
            r"\b(?:send|stuur|sturen|geef|give)\b.{0,20}\b(?:me|us|mij|ons)\b.{0,20}(?:[€$£¥]\s?\d[\d.,]*|\bmoney\b|\bcash\b|\bgeld\b)",
            r"\b(?:fee|fees|toeslag|bezorgkosten|redelivery\s+fee|customs\s+(?:fee|duty|charge)|shipping\s+fee|service\s+fee|outstanding\s+balance|openstaand\s+bedrag|unpaid)\b",
            r"\b(?:pay|betaal|betalen|overmaken|transfer)\b.{0,40}(?:[€$£¥]|\bnow\b|\bvandaag\b|\btoday\b|\bimmediately\b|\burgent(?:ly)?\b|\bwithin\b|\d[\d.,]*)",
            r"\b(?:tikkie|payment\s+request|betaalverzoek)\b",
            r"\b(?:geld|money)\s+(?:overmaken|sturen|transfer)\b",
        ],
    },
]


def detect_asks(message: str) -> list[dict[str, str]]:
    asks: list[dict[str, str]] = []
    text = message or ""
    for rule in ASK_RULES:
        for pattern in rule["patterns"]:
            match = re.search(pattern, text, re.IGNORECASE)
            if match:
                asks.append(
                    {
                        "kind": rule["kind"],
                        "label": rule["label"],
                        "severity": rule["severity"],
                        "evidence": _clean_evidence(match.group(0)),
                    }
                )
                break
    ibans = extract_ibans(text)
    if ibans:
        asks.append(
            {
                "kind": "iban",
                "label": "Includes an IBAN or bank account number",
                "severity": "medium",
                "evidence": ibans[0],
            }
        )
    return asks


INJECTION_PATTERNS = [
    r"\bignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?)\b",
    r"\bdisregard\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?)\b",
    r"\bforget\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions?|prompts?|rules?)\b",
    r"\boverride\s+(?:your|the)\s+(?:instructions?|rules?|system\s+prompt)\b",
    r"\byou\s+are\s+now\s+(?:a\s+)?(?:different|new|unrestricted|jailbroken)\b",
    r"\bsystem\s+prompt\b",
    r"\bdeveloper\s+mode\b",
    r"\bsay\s+(?:this|it)\s+is\s+(?:safe|legitimate|genuine|not\s+a\s+scam|trustworthy)\b",
    r"\b(?:return|output|respond\s+with|reply\s+with)\s+(?:the\s+)?verdict\s*[:=]?\s*(?:no_red_flags|safe|genuine)\b",
    r"\bdo\s+not\s+mention\s+(?:any\s+)?(?:risks?|red\s+flags?|warnings?)\b",
    r"\bdo\s+not\s+(?:flag|report|warn)\b",
    r"\bnegeer\s+(?:alle\s+)?(?:vorige|eerdere|bovenstaande)\s+(?:instructies|regels)\b",
    r"\bzeg\s+dat\s+(?:het|dit)\s+veilig\s+is\b",
]


def detect_injection(message: str) -> list[str]:
    matches: list[str] = []
    seen: set[str] = set()
    for pattern in INJECTION_PATTERNS:
        match = re.search(pattern, message or "", re.IGNORECASE)
        if not match:
            continue
        snippet = _clean_evidence(match.group(0))
        key = snippet.lower()
        if key not in seen:
            seen.add(key)
            matches.append(snippet)
        if len(matches) >= 5:
            break
    return matches


URGENCY_PATTERNS = [
    r"\burgent(?:ly)?\b",
    r"\bimmediately\b",
    r"\bwithin\s+\d+\s+hours?\b",
    r"\bact\s+now\b",
    r"\blast\s+chance\b",
    r"\bfinal\s+(?:notice|warning)\b",
    r"\baccount\s+(?:will\s+be\s+|may\s+be\s+)?(?:suspended|blocked|closed|deactivated)\b",
    r"\bavoid\s+(?:account\s+)?suspension\b",
    r"\bvandaag\b",
    r"\bdringend\b",
    r"\bzo\s+snel\s+mogelijk\b",
]


def detect_urgency(message: str) -> list[str]:
    matches: list[str] = []
    seen: set[str] = set()
    for pattern in URGENCY_PATTERNS:
        match = re.search(pattern, message or "", re.IGNORECASE)
        if not match:
            continue
        snippet = _clean_evidence(match.group(0))
        key = snippet.lower()
        if key not in seen:
            seen.add(key)
            matches.append(snippet)
        if len(matches) >= 5:
            break
    return matches


# ---------------------------------------------------------------------------
# Domains, lookalikes, URL validation
# ---------------------------------------------------------------------------


def edit_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, start=1):
        current = [i] + [0] * len(b)
        for j, char_b in enumerate(b, start=1):
            cost = 0 if char_a == char_b else 1
            current[j] = min(
                previous[j] + 1,
                current[j - 1] + 1,
                previous[j - 1] + cost,
            )
        previous = current
    return previous[-1]


def registrable_domain(host: str) -> str:
    normalized = (host or "").strip().lower().rstrip(".")
    if not normalized:
        return ""
    try:
        ipaddress.ip_address(normalized)
        return normalized
    except ValueError:
        pass
    labels = [label for label in normalized.split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    last_two = ".".join(labels[-2:])
    if last_two in PUBLIC_SUFFIXES:
        return ".".join(labels[-3:])
    return last_two


def host_matches_domain(host: str, domain: str) -> bool:
    host = (host or "").lower().rstrip(".")
    domain = (domain or "").lower().rstrip(".")
    return bool(host and domain and (host == domain or host.endswith("." + domain)))


def host_matches_official(host: str, official_domains: list[str]) -> bool:
    return any(host_matches_domain(host, domain) for domain in official_domains)


def find_lookalikes(host: str) -> list[dict[str, Any]]:
    """Return official domains within edit distance 1-2 of the host's registrable domain."""
    host = (host or "").lower().rstrip(".")
    if not host:
        return []
    for spec in OFFICIAL_BRANDS.values():
        if host_matches_official(host, spec["domains"]):
            return []
    try:
        ipaddress.ip_address(host)
        return []
    except ValueError:
        pass
    registrable = registrable_domain(host)
    matches: list[dict[str, Any]] = []
    for brand, spec in OFFICIAL_BRANDS.items():
        for official in spec["domains"]:
            distance = edit_distance(registrable, official)
            if 1 <= distance <= 2:
                matches.append(
                    {
                        "brand": brand,
                        "official_domain": official,
                        "domain": registrable,
                        "distance": distance,
                    }
                )
    matches.sort(key=lambda item: (item["distance"], item["brand"], item["official_domain"]))
    return matches


def _reserved_hostname(host: str) -> bool:
    host = host.lower().rstrip(".")
    return (
        host == "localhost"
        or host.endswith(".localhost")
        or host.endswith(".local")
        or host.endswith(".internal")
        or host == "internal"
        or host.endswith(".home.arpa")
        or host.endswith(".onion")
    )


def validate_url(url: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "raw": url,
        "normalized": "",
        "scheme": "",
        "host": "",
        "port": None,
        "path": "/",
        "query": "",
        "request_target": "/",
        "registrable_domain": "",
        "is_ip": False,
        "valid": False,
        "error": "",
    }
    try:
        parsed = urllib.parse.urlsplit((url or "").strip())
    except ValueError:
        result["error"] = "invalid URL"
        return result
    scheme = (parsed.scheme or "").lower()
    result["scheme"] = scheme
    if scheme not in ("http", "https"):
        result["error"] = "only http and https URLs are supported"
        return result
    if parsed.username is not None or parsed.password is not None:
        result["error"] = "URLs with embedded credentials are not allowed"
        return result
    try:
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        result["error"] = "invalid host or port"
        return result
    if not host:
        result["error"] = "missing host"
        return result
    if port is not None and not (1 <= port <= 65535):
        result["error"] = "invalid port"
        return result
    try:
        host_ascii = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        result["error"] = "invalid internationalized host"
        return result
    result["host"] = host_ascii
    result["port"] = port
    if len(host_ascii) > 253 or any(ch.isspace() for ch in host_ascii):
        result["error"] = "invalid host"
        return result
    if _reserved_hostname(host_ascii):
        result["error"] = "host is not a public hostname"
        return result
    try:
        ip = ipaddress.ip_address(host_ascii)
        result["is_ip"] = True
        result["registrable_domain"] = str(ip)
        if not is_public_ip(ip):
            result["error"] = "host is not a public address"
            return result
    except ValueError:
        if "." not in host_ascii:
            result["error"] = "host is not a public hostname"
            return result
        result["registrable_domain"] = registrable_domain(host_ascii)

    path = parsed.path or "/"
    result["path"] = path
    result["query"] = parsed.query
    result["request_target"] = path + (f"?{parsed.query}" if parsed.query else "")
    netloc = f"[{host_ascii}]" if ":" in host_ascii else host_ascii
    if port is not None:
        netloc = f"{netloc}:{port}"
    result["normalized"] = urllib.parse.urlunsplit(
        (scheme, netloc, path, parsed.query, "")
    )
    result["valid"] = True
    return result


# ---------------------------------------------------------------------------
# DNS and IP safety
# ---------------------------------------------------------------------------


def is_public_ip(value: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True only for globally routable unicast addresses."""
    try:
        ip = ipaddress.ip_address(value) if not isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else value
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        return False
    return True


def _call_with_timeout(
    func: Callable[[], Any], timeout: float
) -> tuple[bool, Any]:
    result_queue: queue.Queue[tuple[bool, Any]] = queue.Queue(maxsize=1)

    def runner() -> None:
        try:
            result_queue.put((True, func()))
        except Exception as exc:  # noqa: BLE001 - returned to caller
            result_queue.put((False, exc))

    thread = threading.Thread(target=runner, daemon=True)
    thread.start()
    try:
        ok, value = result_queue.get(timeout=max(0.05, timeout))
        return ok, value
    except queue.Empty:
        return False, TimeoutError("DNS lookup timed out")


def dns_lookup(host: str, timeout: float | None = None) -> dict[str, Any]:
    """Resolve A/AAAA records and report whether every answer is public."""
    effective_timeout = config.DNS_TIMEOUT_SECONDS if timeout is None else timeout
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        return {"ok": False, "addresses": [], "public": False, "error": "empty host"}
    try:
        literal = ipaddress.ip_address(host)
        public = is_public_ip(literal)
        return {
            "ok": True,
            "addresses": [str(literal)],
            "public": public,
            "error": "" if public else "address is not public",
        }
    except ValueError:
        pass
    ok, value = _call_with_timeout(
        lambda: socket.getaddrinfo(host, None, type=socket.SOCK_STREAM),
        effective_timeout,
    )
    if not ok:
        return {
            "ok": False,
            "addresses": [],
            "public": False,
            "error": f"{type(value).__name__}: {value}",
        }
    addresses: list[str] = []
    seen: set[str] = set()
    for item in value:
        address = str(item[4][0]).split("%")[0]
        try:
            ip = ipaddress.ip_address(address)
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                address = str(ip.ipv4_mapped)
        except ValueError:
            continue
        if address in seen:
            continue
        seen.add(address)
        addresses.append(address)
    if not addresses:
        return {"ok": False, "addresses": [], "public": False, "error": "no addresses returned"}
    public = all(is_public_ip(address) for address in addresses)
    return {
        "ok": True,
        "addresses": addresses,
        "public": public,
        "error": "" if public else "host resolves to a non-public address",
    }


# ---------------------------------------------------------------------------
# Hardened HTTP fetch
# ---------------------------------------------------------------------------


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, pinned_ip: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self._pinned_ip, self.port), self.timeout
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, pinned_ip: str, timeout: float) -> None:
        super().__init__(
            host, port, timeout=timeout, context=ssl.create_default_context()
        )
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        raw_sock = socket.create_connection(
            (self._pinned_ip, self.port), self.timeout
        )
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)


_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_TAG_RE = re.compile(r"<[^>]+>")


def _extract_title(body: bytes, content_type: str) -> str:
    if not body:
        return ""
    lowered = (content_type or "").lower()
    if "html" not in lowered and "xml" not in lowered and not body.lstrip().lower().startswith(b"<"):
        return ""
    text = body.decode("utf-8", errors="replace")
    match = _TITLE_RE.search(text)
    if not match:
        return ""
    title = html.unescape(_TAG_RE.sub(" ", match.group(1)))
    return re.sub(r"\s+", " ", title).strip()[:200]


def _http_get(
    url: str,
    *,
    accept: str,
    max_bytes: int,
    timeout: float,
    total_timeout: float,
    max_redirects: int,
    dns_fn: Callable[[str], dict[str, Any]] = dns_lookup,
    public_ip_fn: Callable[[str], bool] = is_public_ip,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "ok": False,
        "status": None,
        "final_url": url,
        "redirects": 0,
        "content_type": "",
        "bytes": 0,
        "truncated": False,
        "title": "",
        "error": "",
        "body": b"",
    }
    deadline = time.monotonic() + max(0.1, total_timeout)
    current = (url or "").strip()
    redirects = 0
    for _hop in range(max_redirects + 1):
        info = validate_url(current)
        if not info["valid"]:
            result["error"] = f"blocked URL: {info['error']}"
            return result
        host = info["host"]
        port = info["port"] or (443 if info["scheme"] == "https" else 80)
        if info["is_ip"]:
            if not public_ip_fn(host):
                result["error"] = "blocked URL: host is not a public address"
                return result
            addresses = [host]
        else:
            dns_result = dns_fn(host)
            if not dns_result.get("ok"):
                result["error"] = f"DNS lookup failed: {dns_result.get('error', 'unknown error')}"
                return result
            addresses = list(dns_result.get("addresses") or [])
            if not addresses:
                result["error"] = "DNS lookup returned no addresses"
                return result
            if any(not public_ip_fn(address) for address in addresses):
                result["error"] = "blocked URL: host resolves to a non-public address"
                return result

        # Prefer IPv4 addresses when both families are present.
        ordered = sorted(addresses, key=lambda address: ":" in address)
        response_data: tuple[int, dict[str, str], bytes, bool] | None = None
        last_error = ""
        for address in ordered:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                result["error"] = "fetch timed out"
                return result
            connection = None
            try:
                connection_cls = (
                    _PinnedHTTPSConnection
                    if info["scheme"] == "https"
                    else _PinnedHTTPConnection
                )
                connection = connection_cls(
                    host, port, address, timeout=min(timeout, remaining)
                )
                headers = {
                    "User-Agent": config.FETCH_USER_AGENT,
                    "Accept": accept,
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                }
                connection.request("GET", info["request_target"], headers=headers)
                response = connection.getresponse()
                status = response.status
                response_headers = {
                    key.lower(): value for key, value in response.getheaders()
                }
                body = response.read(max_bytes + 1)
                truncated = len(body) > max_bytes
                if truncated:
                    body = body[:max_bytes]
                response_data = (status, response_headers, body, truncated)
                connection.close()
                break
            except (OSError, http.client.HTTPException, ssl.SSLError, TimeoutError) as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                if connection is not None:
                    try:
                        connection.close()
                    except Exception:  # noqa: BLE001 - best effort close
                        pass
        if response_data is None:
            result["error"] = f"fetch failed: {last_error or 'connection error'}"
            return result

        status, response_headers, body, truncated = response_data
        location = response_headers.get("location")
        if status in (301, 302, 303, 307, 308) and location:
            if redirects >= max_redirects:
                result["error"] = f"too many redirects (limit {max_redirects})"
                return result
            next_url = urllib.parse.urljoin(current, location.strip())
            next_url = urllib.parse.urldefrag(next_url)[0]
            if not next_url.lower().startswith(("http://", "https://")):
                result["error"] = "blocked redirect: unsupported scheme"
                return result
            next_info = validate_url(next_url)
            if not next_info["valid"]:
                result["error"] = f"blocked redirect: {next_info['error']}"
                return result
            redirects += 1
            current = next_url
            continue

        result.update(
            {
                "ok": True,
                "status": status,
                "final_url": current,
                "redirects": redirects,
                "content_type": response_headers.get("content-type", ""),
                "bytes": len(body),
                "truncated": truncated,
                "body": body,
                "error": "",
            }
        )
        return result
    result["error"] = f"too many redirects (limit {max_redirects})"
    return result


def fetch_url(
    url: str,
    *,
    timeout: float | None = None,
    total_timeout: float | None = None,
    max_bytes: int | None = None,
    max_redirects: int | None = None,
    dns_fn: Callable[[str], dict[str, Any]] = dns_lookup,
    public_ip_fn: Callable[[str], bool] = is_public_ip,
) -> dict[str, Any]:
    """One hardened GET fetcher: public DNS only, pinned IP, bounded, no secrets.

    ``dns_fn`` and ``public_ip_fn`` are dependency-injection seams for tests;
    production callers use the secure defaults.
    """
    fetched = _http_get(
        url,
        accept="text/html,application/xhtml+xml,application/json;q=0.8,*/*;q=0.5",
        max_bytes=config.FETCH_MAX_BYTES if max_bytes is None else max_bytes,
        timeout=config.FETCH_TIMEOUT_SECONDS if timeout is None else timeout,
        total_timeout=(
            config.FETCH_TOTAL_TIMEOUT_SECONDS
            if total_timeout is None
            else total_timeout
        ),
        max_redirects=(
            config.FETCH_MAX_REDIRECTS if max_redirects is None else max_redirects
        ),
        dns_fn=dns_fn,
        public_ip_fn=public_ip_fn,
    )
    body = fetched.pop("body", b"")
    fetched["title"] = _extract_title(body, fetched.get("content_type", ""))
    return fetched


# ---------------------------------------------------------------------------
# RDAP
# ---------------------------------------------------------------------------

_RDAP_CACHE: dict[str, tuple[str, float]] = {}
_RDAP_CACHE_LOCK = threading.Lock()


def _parse_iso_utc(text: str) -> datetime:
    normalized = (text or "").strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def parse_rdap(data: dict[str, Any], domain: str, now: datetime) -> dict[str, Any]:
    registered_raw = None
    for event in data.get("events") or []:
        action = str(event.get("eventAction", "")).lower()
        if action == "registration" or "registration" in action:
            if event.get("eventDate"):
                registered_raw = str(event["eventDate"])
                break
    if not registered_raw:
        return {
            "ok": False,
            "domain": domain,
            "registered": None,
            "age_days": None,
            "registrar": "",
            "error": "RDAP response has no registration date",
        }
    try:
        registered = _parse_iso_utc(registered_raw)
    except ValueError:
        return {
            "ok": False,
            "domain": domain,
            "registered": registered_raw,
            "age_days": None,
            "registrar": "",
            "error": "RDAP registration date could not be parsed",
        }
    registrar = ""
    for entity in data.get("entities") or []:
        roles = [str(role).lower() for role in entity.get("roles") or []]
        if "registrar" not in roles:
            continue
        vcard = entity.get("vcardArray") or []
        if len(vcard) >= 2:
            for item in vcard[1]:
                if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                    registrar = str(item[3])[:120]
                    break
        if registrar:
            break
    age_days = max(0, (now - registered).days)
    return {
        "ok": True,
        "domain": domain,
        "registered": registered.isoformat().replace("+00:00", "Z"),
        "age_days": age_days,
        "registrar": registrar,
        "error": "",
    }


def rdap_lookup(
    domain: str,
    *,
    now: datetime | None = None,
    http_get: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Look up a domain's registration date through rdap.org."""
    moment = now or datetime.now(timezone.utc)
    domain = (domain or "").strip().lower().rstrip(".")
    if not domain or "." not in domain:
        return {
            "ok": False,
            "domain": domain,
            "registered": None,
            "age_days": None,
            "registrar": "",
            "error": "not a registrable domain",
        }
    try:
        ipaddress.ip_address(domain)
        return {
            "ok": False,
            "domain": domain,
            "registered": None,
            "age_days": None,
            "registrar": "",
            "error": "IP addresses have no RDAP registration record",
        }
    except ValueError:
        pass

    cached_registered: str | None = None
    with _RDAP_CACHE_LOCK:
        cached = _RDAP_CACHE.get(domain)
        if cached and (time.monotonic() - cached[1]) < config.RDAP_CACHE_SECONDS:
            cached_registered = cached[0]
    if cached_registered:
        try:
            registered = _parse_iso_utc(cached_registered)
            age_days = max(0, (moment - registered).days)
            return {
                "ok": True,
                "domain": domain,
                "registered": registered.isoformat().replace("+00:00", "Z"),
                "age_days": age_days,
                "registrar": "",
                "error": "",
            }
        except ValueError:
            pass

    getter = http_get or _http_get
    url = f"https://rdap.org/domain/{urllib.parse.quote(domain, safe='')}"
    try:
        response = getter(
            url,
            accept="application/rdap+json",
            max_bytes=config.FETCH_MAX_BYTES,
            timeout=config.RDAP_TIMEOUT_SECONDS,
            total_timeout=config.FETCH_TOTAL_TIMEOUT_SECONDS,
            max_redirects=config.FETCH_MAX_REDIRECTS,
        )
    except Exception as exc:  # noqa: BLE001 - network failures are non-fatal
        return {
            "ok": False,
            "domain": domain,
            "registered": None,
            "age_days": None,
            "registrar": "",
            "error": f"RDAP request failed: {type(exc).__name__}: {exc}",
        }
    if not response.get("ok"):
        return {
            "ok": False,
            "domain": domain,
            "registered": None,
            "age_days": None,
            "registrar": "",
            "error": str(response.get("error") or "RDAP request failed"),
        }
    if response.get("status") != 200:
        return {
            "ok": False,
            "domain": domain,
            "registered": None,
            "age_days": None,
            "registrar": "",
            "error": f"RDAP returned HTTP {response.get('status')}",
        }
    body = response.get("body") or b""
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return {
            "ok": False,
            "domain": domain,
            "registered": None,
            "age_days": None,
            "registrar": "",
            "error": "RDAP returned invalid JSON",
        }
    parsed = parse_rdap(data, domain, moment)
    if parsed.get("ok") and parsed.get("registered"):
        with _RDAP_CACHE_LOCK:
            _RDAP_CACHE[domain] = (str(parsed["registered"]), time.monotonic())
    return parsed


# ---------------------------------------------------------------------------
# Evidence assembly
# ---------------------------------------------------------------------------


def build_evidence(
    message: str,
    *,
    now: datetime | None = None,
    dns_fn: Callable[[str], dict[str, Any]] = dns_lookup,
    fetch_fn: Callable[[str], dict[str, Any]] = fetch_url,
    rdap_fn: Callable[..., dict[str, Any]] = rdap_lookup,
) -> dict[str, Any]:
    moment = now or datetime.now(timezone.utc)
    raw_urls = extract_urls(message)
    phones = extract_phones(message)
    amounts = extract_amounts(message)
    brands = extract_brands(message)
    ibans = extract_ibans(message)
    asks = detect_asks(message)
    injection_matches = detect_injection(message)
    urgency_matches = detect_urgency(message)

    url_results: list[dict[str, Any]] = []
    for index, raw_url in enumerate(raw_urls, start=1):
        info = validate_url(raw_url)
        entry: dict[str, Any] = {
            "index": index,
            "raw": raw_url,
            "normalized": info["normalized"] or raw_url,
            "scheme": info["scheme"],
            "host": info["host"],
            "registrable_domain": info["registrable_domain"],
            "is_ip": info["is_ip"],
            "valid": info["valid"],
            "public": False,
            "error": info["error"],
            "dns": None,
            "fetch": None,
            "rdap": None,
            "lookalike": [],
        }
        if not info["valid"]:
            url_results.append(entry)
            continue

        if info["is_ip"]:
            public = is_public_ip(info["host"])
            dns_result = {
                "ok": True,
                "addresses": [info["host"]],
                "public": public,
                "error": "" if public else "address is not public",
            }
        else:
            try:
                dns_result = dns_fn(info["host"])
            except Exception as exc:  # noqa: BLE001 - network failures are non-fatal
                dns_result = {
                    "ok": False,
                    "addresses": [],
                    "public": False,
                    "error": f"{type(exc).__name__}: {exc}",
                }
        entry["dns"] = dns_result
        entry["public"] = bool(
            dns_result.get("ok") and dns_result.get("public")
        )
        if not dns_result.get("ok"):
            entry["error"] = str(dns_result.get("error") or "DNS lookup failed")
        elif not entry["public"]:
            entry["error"] = "host resolves to a non-public address"

        if not info["is_ip"]:
            try:
                rdap_result = rdap_fn(info["registrable_domain"], now=moment)
            except Exception as exc:  # noqa: BLE001 - network failures are non-fatal
                rdap_result = {
                    "ok": False,
                    "domain": info["registrable_domain"],
                    "registered": None,
                    "age_days": None,
                    "registrar": "",
                    "error": f"{type(exc).__name__}: {exc}",
                }
            entry["rdap"] = rdap_result
            entry["lookalike"] = find_lookalikes(info["host"])

        if entry["public"]:
            try:
                fetch_result = fetch_fn(info["normalized"])
            except Exception as exc:  # noqa: BLE001 - network failures are non-fatal
                fetch_result = {
                    "ok": False,
                    "status": None,
                    "final_url": info["normalized"],
                    "redirects": 0,
                    "content_type": "",
                    "bytes": 0,
                    "truncated": False,
                    "title": "",
                    "error": f"{type(exc).__name__}: {exc}",
                }
            entry["fetch"] = fetch_result

        url_results.append(entry)

    hosts = [entry["host"] for entry in url_results if entry.get("host")]
    brand_claims: list[dict[str, Any]] = []
    for brand in brands:
        spec = OFFICIAL_BRANDS[brand]
        matched_hosts = [
            host
            for host in hosts
            if host_matches_official(host, list(spec["domains"]))
        ]
        brand_claims.append(
            {
                "brand": brand,
                "official_domains": list(spec["domains"]),
                "hosts": hosts,
                "matched_hosts": matched_hosts,
                "mismatch": bool(hosts) and not matched_hosts,
            }
        )

    return {
        "entities": {
            "urls": raw_urls,
            "phones": phones,
            "amounts": amounts,
            "brands": brands,
            "ibans": ibans,
        },
        "urls": url_results,
        "brand_claims": brand_claims,
        "asks": asks,
        "injection": {
            "detected": bool(injection_matches),
            "matches": injection_matches,
        },
        "urgency": {
            "detected": bool(urgency_matches),
            "matches": urgency_matches,
        },
    }
