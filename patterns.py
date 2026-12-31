"""Seeded scam patterns: Pinecone documents plus local deterministic fallbacks."""

from __future__ import annotations

import re
from typing import Any

SEED_PATTERNS: list[dict[str, str]] = [
    {
        "id": "pattern-01-parcel-fee",
        "label": "Fake parcel delivery fee",
        "severity": "medium",
        "text": (
            "A fake parcel delivery SMS claims a package could not be delivered "
            "and asks for a small redelivery or customs fee through a link. "
            "PostNL, DHL or another courier says: uw pakket kon niet worden "
            "bezorgd, betaal de toeslag vandaag via deze link."
        ),
    },
    {
        "id": "pattern-02-bank-fraud-alert",
        "label": "Fake bank fraud alert",
        "severity": "medium",
        "text": (
            "A fake bank fraud alert says a suspicious transaction happened and "
            "urges the customer to move money to a safe account or approve a "
            "transfer to stop the fraud. Verdachte transactie, verplaats je geld "
            "naar een veilige rekening."
        ),
    },
    {
        "id": "pattern-03-payout-failed",
        "label": "Fake payout failure asking for bank details",
        "severity": "medium",
        "text": (
            "A fake payment processor or marketplace email says a payout failed "
            "because bank details could not be verified, and asks the recipient "
            "to update bank details within a deadline to avoid account suspension. "
            "Stripe payout failed, update your bank details."
        ),
    },
    {
        "id": "pattern-04-family-new-number",
        "label": "Family member on a new number asking for money",
        "severity": "medium",
        "text": (
            "Someone claims to be a family member texting from a new phone number "
            "because their old phone broke or was lost, then asks for urgent money "
            "by transfer. Hi mum, this is my new number, it is your son, my phone "
            "broke, can you send me money urgently."
        ),
    },
    {
        "id": "pattern-05-tax-refund",
        "label": "Fake tax refund",
        "severity": "medium",
        "text": (
            "A fake tax authority message offers a tax refund or teruggave and "
            "asks the recipient to claim it through a link by confirming bank "
            "details. Belastingdienst refund, claim your tax return now."
        ),
    },
    {
        "id": "pattern-06-traffic-fine",
        "label": "Fake traffic or parking fine",
        "severity": "medium",
        "text": (
            "A fake traffic fine or parking fine notice from CJIB says an unpaid "
            "boete must be paid immediately through a link to avoid a penalty. "
            "Verkeersboete, betaal je boete vandaag."
        ),
    },
    {
        "id": "pattern-07-energy-refund",
        "label": "Fake energy rebate",
        "severity": "medium",
        "text": (
            "A fake energy company message promises an energy refund or "
            "compensation and asks the customer to claim it by following a link "
            "and entering bank details. Energie teruggave, claim je compensatie."
        ),
    },
    {
        "id": "pattern-08-subscription-renewal",
        "label": "Fake subscription renewal or failed payment",
        "severity": "medium",
        "text": (
            "A fake subscription renewal notice says a membership or abonnement "
            "payment failed or has expired, and asks to update payment details "
            "through a link to keep the service active."
        ),
    },
    {
        "id": "pattern-09-job-offer-task",
        "label": "Fake easy-money job or task scam",
        "severity": "medium",
        "text": (
            "A fake job offer promises easy money for simple online tasks such as "
            "liking videos or reviewing hotels, then moves the conversation to "
            "WhatsApp or Telegram and asks for a deposit or commission."
        ),
    },
    {
        "id": "pattern-10-crypto-investment",
        "label": "Fake crypto investment",
        "severity": "medium",
        "text": (
            "A fake cryptocurrency investment offer promises guaranteed high "
            "returns on bitcoin, ethereum or USDT trading and pushes the victim "
            "to deposit funds or connect a crypto wallet."
        ),
    },
    {
        "id": "pattern-11-gift-card-request",
        "label": "Gift card or voucher request",
        "severity": "medium",
        "text": (
            "A scammer asks the victim to buy gift cards, cadeaukaarten, iTunes "
            "cards or vouchers and send the codes to help a relative, pay a bill, "
            "or unlock an account."
        ),
    },
    {
        "id": "pattern-12-account-verify",
        "label": "Fake account suspension or verification",
        "severity": "medium",
        "text": (
            "A fake account security message says the account or rekening is "
            "suspended, blocked or shows unusual activity, and asks the user to "
            "click a link and log in to verify their identity and password."
        ),
    },
    {
        "id": "pattern-13-boss-gift-card",
        "label": "Boss or colleague gift card request",
        "severity": "medium",
        "text": (
            "Someone pretending to be a boss, manager or colleague messages an "
            "employee from an unknown number asking them to buy gift cards or "
            "vouchers for clients urgently and keep it confidential."
        ),
    },
    {
        "id": "pattern-14-lottery-prize",
        "label": "Fake lottery or prize win",
        "severity": "medium",
        "text": (
            "A fake lottery or prize message says the recipient won a prize, "
            "iPhone or jackpot and must pay a fee, tax or delivery cost to claim "
            "the winnings through a link."
        ),
    },
    {
        "id": "pattern-15-support-callback",
        "label": "Fake tech support warning or callback",
        "severity": "medium",
        "text": (
            "A fake Microsoft or Apple tech support warning says the computer, "
            "phone or device is infected or hacked and urges the user to call a "
            "support number or install remote access urgently."
        ),
    },
]

# Each local rule fires when every group matches somewhere in the message.
LOCAL_RULES: list[dict[str, Any]] = [
    {
        "id": "pattern-01-parcel-fee",
        "label": "Fake parcel delivery fee",
        "severity": "medium",
        "groups": [
            r"\b(?:postnl|dhl|parcel|package|pakket|bezorging|delivery|redelivery)\b",
            r"\b(?:fee|toeslag|redelivery|customs|betaal|betalen|pay|unpaid|openstaand|bezorgkosten)\b",
        ],
    },
    {
        "id": "pattern-02-bank-fraud-alert",
        "label": "Fake bank fraud alert",
        "severity": "medium",
        "groups": [
            r"\b(?:fraud|verdachte\s+transactie|suspicious\s+transaction|safe\s+account|veilige\s+rekening|move\s+your\s+money|geld\s+verplaatsen)\b",
            r"\b(?:bank|rekening|account|transfer|overmaken|money|geld)\b",
        ],
    },
    {
        "id": "pattern-03-payout-failed",
        "label": "Fake payout failure asking for bank details",
        "severity": "medium",
        "groups": [
            r"\b(?:payout|uitbetaling|payment\s+failed|betaling\s+mislukt)\b",
            r"\b(?:bank\s+details|bankgegevens|rekeninggegevens|update\s+your\s+bank|verify\s+your\s+account|verifieer)\b",
        ],
    },
    {
        "id": "pattern-04-family-new-number",
        "label": "Family member on a new number asking for money",
        "severity": "medium",
        "groups": [
            r"\b(?:new\s+number|nieuw\s+nummer|this\s+is\s+my\s+new\s+number|phone\s+broke|phone\s+is\s+broken|telefoon\s+kapot)\b",
            r"\b(?:son|daughter|mum|mom|mother|dad|father|zoon|dochter|moeder|vader)\b",
        ],
    },
    {
        "id": "pattern-05-tax-refund",
        "label": "Fake tax refund",
        "severity": "medium",
        "groups": [
            r"\b(?:belastingdienst|tax\s+refund|belastingteruggave|tax\s+return)\b",
            r"\b(?:refund|teruggave|claim|bank|link)\b",
        ],
    },
    {
        "id": "pattern-06-traffic-fine",
        "label": "Fake traffic or parking fine",
        "severity": "medium",
        "groups": [
            r"\b(?:cjib|traffic\s+fine|verkeersboete|speeding\s+fine|parking\s+fine)\b",
            r"\b(?:pay|betaal|boete|fine)\b",
        ],
    },
    {
        "id": "pattern-07-energy-refund",
        "label": "Fake energy rebate",
        "severity": "medium",
        "groups": [
            r"\b(?:energy|energie|essent|eneco|vattenfall|nuon)\b",
            r"\b(?:refund|teruggave|compensation|compensatie)\b",
            r"\b(?:link|claim|bank)\b",
        ],
    },
    {
        "id": "pattern-08-subscription-renewal",
        "label": "Fake subscription renewal or failed payment",
        "severity": "medium",
        "groups": [
            r"\b(?:subscription|abonnement|membership|renewal|verlenging)\b",
            r"\b(?:failed|mislukt|expired|verlopen|renew|update\s+payment|payment\s+method)\b",
        ],
    },
    {
        "id": "pattern-09-job-offer-task",
        "label": "Fake easy-money job or task scam",
        "severity": "medium",
        "groups": [
            r"\b(?:work\s+from\s+home|easy\s+money|part[-\s]?time\s+job|task\s+scam|like\s+videos|hotel\s+review|bijbaan|extra\s+geld|online\s+job)\b",
            r"\b(?:whatsapp|telegram|daily\s+pay|per\s+day|commission|provision)\b",
        ],
    },
    {
        "id": "pattern-10-crypto-investment",
        "label": "Fake crypto investment",
        "severity": "medium",
        "groups": [
            r"\b(?:crypto|bitcoin|usdt|ethereum|forex)\b",
            r"\b(?:guaranteed|guarantee|profit|returns|rendement|investment|invest|trading)\b",
        ],
    },
    {
        "id": "pattern-11-gift-card-request",
        "label": "Gift card or voucher request",
        "severity": "medium",
        "groups": [
            r"\b(?:gift\s*cards?|cadeaukaarten?|itunes\s+cards?|steam\s+cards?|google\s+play\s+cards?|vouchers?|waardebonnen?)\b",
            r"\b(?:buy|send|purchase|codes?|stuur|koop)\b",
        ],
    },
    {
        "id": "pattern-12-account-verify",
        "label": "Fake account suspension or verification",
        "severity": "medium",
        "groups": [
            r"\b(?:account|rekening)\b",
            r"\b(?:suspended|blocked|locked|geblokkeerd|geschorst|unusual\s+activity|onverwachte\s+activiteit|verify\s+your\s+account|verifieer\s+je\s+account)\b",
            r"\b(?:click|link|login|inloggen|verify|verifieer|password|wachtwoord)\b",
        ],
    },
    {
        "id": "pattern-13-boss-gift-card",
        "label": "Boss or colleague gift card request",
        "severity": "medium",
        "groups": [
            r"\b(?:boss|manager|ceo|colleague|leidinggevende|baas)\b",
            r"\b(?:gift\s*card|cadeaukaart|voucher)\b",
        ],
    },
    {
        "id": "pattern-14-lottery-prize",
        "label": "Fake lottery or prize win",
        "severity": "medium",
        "groups": [
            r"\b(?:winner|you\s+won|prize|lottery|loterij|jackpot|iphone)\b",
            r"\b(?:claim|fee|pay|betaal|delivery|bezorgkosten|tax)\b",
        ],
    },
    {
        "id": "pattern-15-support-callback",
        "label": "Fake tech support warning or callback",
        "severity": "medium",
        "groups": [
            r"\b(?:microsoft|apple|windows|computer|device|virus|hacked|gehackt)\b",
            r"\b(?:call|bel|support|helpdesk|technician)\b",
            r"\b(?:urgent|immediately|warning|waarschuwing|blocked|geblokkeerd|infected)\b",
        ],
    },
    {
        "id": "pattern-16-income-pitch",
        "label": "Unsolicited income-claim pitch",
        "severity": "medium",
        "groups": [
            r"(?:[€$£¥]\s?\d+(?:[.,]\d+)?\s*[km]?)\s+(?:in|within|over)\s+(?:less\s+than\s+|under\s+|just\s+)?\d+\s*(?:days?|weeks?|months?)",
            r"\bshow\s+you\s+how\s+i\s+do\s+it\b",
            r"\b(?:google\s+meet|zoom|whatsapp)\b",
            r"\bwhat\s+time\s+works\s+for\s+you\b",
        ],
    },
]


def match_local_patterns(message: str) -> list[dict[str, Any]]:
    """Return seeded patterns whose local keyword groups all match."""
    text = message or ""
    matches: list[dict[str, Any]] = []
    for rule in LOCAL_RULES:
        evidence: list[str] = []
        matched = True
        for group in rule["groups"]:
            found = re.search(group, text, re.IGNORECASE)
            if not found:
                matched = False
                break
            evidence.append(found.group(0))
        if matched:
            matches.append(
                {
                    "id": rule["id"],
                    "label": rule["label"],
                    "severity": rule["severity"],
                    "evidence": evidence,
                }
            )
    return matches
