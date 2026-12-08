"""Require genuine records from the correct transaction and reject missing, altered or inconsistent sequence numbers."""

import struct
import unittest

from t7_security_evidence import FIELDS, attach, decode, read_record, validate, verify


def encoded(**updates):
    values = dict.fromkeys(FIELDS, 0)
    values.update(magic=0x31564553, version=1, byte_len=80, clock=10)
    values.update(updates)
    return struct.pack("<20I", *(values[key] for key in FIELDS)).hex()


def log(record, tx=42):
    return f"TXPLANE_KERNEL_SECURITY_EVIDENCE transaction_id={tx} bytes={record}\n"


class SecurityEvidenceTests(unittest.TestCase):
    def test_header_length_flags_and_clock(self):
        self.assertEqual(decode(encoded())["byte_len"], 80)
        for record in ("", encoded()[:-2], encoded() + "00", encoded(magic=0),
                       encoded(version=2), encoded(byte_len=84), encoded(flags=64),
                       encoded(clock=1, handler_enter_ordinal=2)):
            with self.subTest(record=record), self.assertRaises(ValueError):
                decode(record)

    def test_missing_duplicate_and_wrong_transaction(self):
        record = encoded()
        self.assertEqual(read_record(log(record), 42), record)
        for text in ("", log(record, 43), log(record) * 2, log("bad")):
            with self.subTest(text=text), self.assertRaises(ValueError):
                read_record(text, 42)

    def test_kcall_control_and_deny(self):
        validate(encoded(handler_enter_ordinal=3), "kcall", "allow")
        denied = dict(flags=8, kcall_request_count=1, last_kcall_id=4,
                      kcall_request_ordinal=2, deny_count=1)
        validate(encoded(**denied), "kcall", "deny")
        for update in ({"handler_enter_ordinal": 3}, {"last_kcall_id": 5}, {"deny_count": 0}):
            with self.subTest(update=update), self.assertRaises(ValueError):
                validate(encoded(**(denied | update)), "kcall", "deny")

    def test_effect_allow_and_deny(self):
        validate(encoded(flags=16, tx_effect_check_count=1, tx_effect_check_ordinal=3,
                         effect_stage_ordinal=4), "effect", "allow")
        denied = dict(flags=32, tx_effect_check_count=1, tx_effect_check_ordinal=3, deny_count=1)
        validate(encoded(**denied), "effect", "deny")
        with self.assertRaises(ValueError):
            validate(encoded(**denied, effect_stage_ordinal=4), "effect", "deny")
        with self.assertRaises(ValueError):
            validate(encoded(flags=16, tx_effect_check_count=1, tx_effect_check_ordinal=3,
                             effect_stage_ordinal=2), "effect", "allow")

    def test_root_and_cross_domain_latest_view_order(self):
        for prefix, count in (("root", 1), ("cross-domain", 2)):
            validate(encoded(flags=1, call_enter_count=count, call_enter_ordinal=3,
                             memory_view_publish_ordinal=4), "call", prefix + "-allow")
            denied = dict(flags=2, call_enter_count=count, call_enter_ordinal=3, deny_count=1,
                          memory_view_publish_ordinal=0 if count == 1 else 2)
            validate(encoded(**denied), "call", prefix + "-deny")
            with self.assertRaises(ValueError):
                validate(encoded(**(denied | {"memory_view_publish_ordinal": 4})), "call", prefix + "-deny")

    def test_attach_and_independent_verifier_reject_tamper(self):
        record = encoded(handler_enter_ordinal=3)
        events = [{"transaction_id": 42, "phase": "allow"}]
        attach(events, log(record), "kcall")
        verify(events[0], log(record), "kcall")
        events[0]["kernel_security_evidence"] = encoded(handler_enter_ordinal=4)
        with self.assertRaises(ValueError):
            verify(events[0], log(record), "kcall")
        events[0]["kernel_security_evidence"] = record
        with self.assertRaises(ValueError):
            verify(events[0], log(record, 43), "kcall")
        with self.assertRaises(ValueError):
            validate(record, "kcall", "unknown")


if __name__ == "__main__":
    unittest.main()
