"""Validate real kernel SEV1 records. Host events cannot supply missing kernel records."""

import re
import struct


FIELDS = (
    "magic version byte_len flags clock call_enter_ordinal memory_view_publish_ordinal "
    "kcall_request_ordinal handler_enter_ordinal tx_effect_check_ordinal effect_stage_ordinal "
    "call_enter_count kcall_request_count tx_effect_check_count deny_count last_kcall_id "
    "last_frame_id last_contract_handle last_entry_id context_digest"
).split()


def decode(encoded):
    if not isinstance(encoded, str) or not re.fullmatch(r"[0-9a-f]{160}", encoded):
        raise ValueError("Kernel SEV1 must contain exactly 80 bytes")
    record = dict(zip(FIELDS, struct.unpack("<20I", bytes.fromhex(encoded))))
    if (record["magic"], record["version"], record["byte_len"]) != (0x31564553, 1, 80):
        raise ValueError("invalid Kernel SEV1 header")
    if record["flags"] & ~63 or any(
        record[key] > record["clock"] for key in FIELDS if key.endswith("_ordinal")
    ):
        raise ValueError("invalid Kernel SEV1 flags or clock")
    return record


def read_record(text, transaction_id):
    records = re.findall(
        rf"^TXPLANE_KERNEL_SECURITY_EVIDENCE transaction_id={int(transaction_id)} bytes=(\S+)$",
        text, re.MULTILINE,
    )
    if len(records) != 1:
        raise ValueError(f"expected one Kernel SEV1 for transaction {transaction_id}, got {len(records)}")
    decode(records[0])
    return records[0]


def validate(encoded, kind, phase):
    r = decode(encoded)
    phases = {"kcall": {"allow", "deny"}, "effect": {"allow", "deny"},
              "call": {"root-allow", "root-deny", "cross-domain-allow", "cross-domain-deny"}}
    if phase not in phases.get(kind, set()):
        raise ValueError(f"unknown Kernel SEV1 scenario: {kind}/{phase}")
    denied = phase.endswith("deny")
    if kind == "kcall":
        if denied:
            valid = (r["flags"] & 8 and r["kcall_request_count"] == 1
                     and r["last_kcall_id"] == 4 and r["kcall_request_ordinal"] > 0
                     and r["handler_enter_ordinal"] == 0 and r["deny_count"] > 0)
        else:
            # This control transaction precedes hook activation: no policy hook
            # runs, but the real built-in handler must execute.
            valid = r["kcall_request_count"] == 0 and r["handler_enter_ordinal"] > 0
    elif kind == "effect":
        valid = r["tx_effect_check_count"] == 1 and r["tx_effect_check_ordinal"] > 0
        valid = valid and (bool(r["flags"] & (32 if denied else 16)))
        valid = valid and (r["effect_stage_ordinal"] == 0 and r["deny_count"] > 0 if denied
                           else r["effect_stage_ordinal"] > r["tx_effect_check_ordinal"])
    elif kind == "call":
        valid = r["call_enter_count"] == (1 if phase.startswith("root-") else 2)
        valid = valid and r["call_enter_ordinal"] > 0 and bool(r["flags"] & (2 if denied else 1))
        valid = valid and (r["memory_view_publish_ordinal"] < r["call_enter_ordinal"] and r["deny_count"] > 0
                           if denied else r["memory_view_publish_ordinal"] > r["call_enter_ordinal"])
    else:
        raise ValueError(f"unknown Kernel SEV1 scenario: {kind}")
    if not valid:
        raise ValueError(f"Kernel SEV1 contradicts {kind}/{phase}: {r}")


def attach(events, text, kind):
    for event in events:
        tx = event.get("transaction_id", event.get("denied_transaction_id"))
        encoded = read_record(text, tx)
        validate(encoded, kind, event["phase"])
        event["kernel_security_evidence"] = encoded


def verify(event, text, kind):
    tx = event.get("transaction_id", event.get("denied_transaction_id"))
    encoded = read_record(text, tx)
    if event.get("kernel_security_evidence") != encoded:
        raise ValueError("raw observer record differs from the Kernel bytes in the transaction log")
    validate(encoded, kind, event["phase"])
