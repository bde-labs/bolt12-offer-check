from __future__ import annotations

from dataclasses import dataclass
from typing import List
from .encoding import decode_offer
from .tlv import walk
from .rules import check_fields


@dataclass
class Finding:
    check_id: str
    severity: str
    message: str


@dataclass
class OfferReport:
    valid: bool
    findings: List[Finding]
    fields: list


def check_offer(raw: str, now: int | None = None) -> OfferReport:
    findings = []
    def add(check_id, severity, message):
        findings.append(Finding(check_id, severity, message))
    try:
        data = decode_offer(raw)
    except ValueError as exc:
        add('string-format', 'error', str(exc))
        return OfferReport(False, findings, [])
    fields, complete = walk(data, add)
    decoded = check_fields(fields, add, now=now) if complete else [{'type': k, 'value': v.hex()} for k, v in fields]
    return OfferReport(not any(f.severity == 'error' for f in findings), findings, decoded)
