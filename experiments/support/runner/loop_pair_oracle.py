"""Determination of loadgen semantics shared by E06/E08; no qualification for performance or full semantic equivalence is granted."""
from __future__ import annotations

import csv
import io
from pathlib import Path
import re


SEMANTIC_FIELDS = ["sequence", "kind", "transaction_id", "contract_id", "semantic_sha256"]
RESOURCE_FIELDS = ["sequence", "kind", "transaction_id", "contract_id", "status", "latency_ns",
                   "gas_consumed", "fee_amount", "hcalls", "copied_bytes", "native_instructions"]
IDENTITY_FIELDS = SEMANTIC_FIELDS[:4]
NUMBER = re.compile(r"(?:0|[1-9][0-9]*)\Z")
HASH = re.compile(r"[0-9a-f]{64}\Z")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_file(root: Path, name: str, limit=16 * 1024 * 1024):
    path = (root / name).resolve()
    require(path.is_relative_to(root.resolve()), "Evidence path out of bounds")
    require(path.is_file() and path.stat().st_size <= limit, "Lack of evidence or artifacts exceeding the budget")
    return path.read_text(encoding="utf-8")


def read_rows(root, name, fields):
    reader = csv.DictReader(io.StringIO(read_file(root, name)))
    require(reader.fieldnames == fields, "Missing, duplicate, or incorrect order of CSV columns")
    rows = list(reader)
    require(rows and all(set(row) == set(fields) and all(v is not None for v in row.values())
                         for row in rows), "The CSV file is empty or there is an error with the row width")
    return rows


def verify_pair(root: Path, contract: dict):
    """The contract comes from the frozen load input, and cannot be expected from the result.json of the tested adapter."""
    expected = contract["transactions"]
    require(isinstance(expected, list) and expected, "Lack of freezing transaction order")
    require(all(isinstance(row, dict) and set(row) == {"kind", "status"}
                and row["kind"] in ("deploy", "invoke")
                and (row["status"] == "committed" or row["status"] == "rejected:ResourceExhausted")
                for row in expected), "Unknown transaction expectations")
    rejection = any(row["status"] != "committed" for row in expected)
    expected_exit = 1 if rejection else 0
    variants = []
    for variant in ("reference", "candidate"):
        semantic = read_rows(root, f"{variant}-semantic.csv", SEMANTIC_FIELDS)
        resources = read_rows(root, f"{variant}-resources.csv", RESOURCE_FIELDS)
        require(len(semantic) == len(resources) == len(expected), "The quantities of transactions do not match")
        seen = set()
        for index, (digest_row, resource_row, wanted) in enumerate(zip(semantic, resources, expected), 1):
            require(digest_row["sequence"] == resource_row["sequence"] == str(index), "The transaction serial number is missing or duplicate")
            require(all(digest_row[key] == resource_row[key] for key in IDENTITY_FIELDS), "The summary does not match the resource identity")
            require(digest_row["kind"] == wanted["kind"] and resource_row["status"] == wanted["status"], "The transaction results do not meet the expected freezing conditions")
            require(HASH.fullmatch(digest_row["semantic_sha256"]), "Summary of Illegal Status")
            for key in ("transaction_id", "contract_id"):
                require(NUMBER.fullmatch(digest_row[key]), "Illegal trade of identities")
            require(digest_row["transaction_id"] not in seen, "Duplicate transaction ID")
            seen.add(digest_row["transaction_id"])
            for key in RESOURCE_FIELDS[5:]:
                require(NUMBER.fullmatch(resource_row[key]), "Illegal resource or time value")
            # Exclude only timing. Gas, fees, instruction counts, copies and HCALLs must match per transaction.
            del resource_row["latency_ns"]
        require(read_file(root, f"{variant}.exit").strip() == str(expected_exit), "The process exit code does not match")
        log = read_file(root, f"{variant}.log", 64 * 1024 * 1024)
        require("diagnostic_semantics=true timing_valid=false" in log, "Missing diagnostic mode declaration")
        if not rejection:
            markers = [line for line in log.splitlines() if line.startswith("TXPLANE_LOADGEN_RESULT ")]
            require(len(markers) == 1, "Missing or duplicate successful termination markers")
            fields = dict(item.split("=", 1) for item in markers[0].split()[1:])
            require(all(fields.get(key) == value for key, value in {
                "status": "PASS", "backend": "TxPlaneRv32", "configured_backend_count": "1",
                "fallback_count": "0", "source": "single_backend_router",
                "transactions": str(len(expected)), "committed": str(len(expected)),
            }.items()), "The actual number of artifacts executed or submitted does not match the expected number")
        if contract.get("guest") in ("cross-domain", "reentry"):
            calls = sum(row["kind"] == "invoke" and row["status"] == "committed" for row in expected)
            require(calls > 0, "The cross-domain coverage scenario must have a successful call")
            if contract["guest"] == "reentry":
                calls *= 2
            evidence = re.findall(r"^kcalls=([0-9]+) cross_domain_calls=([0-9]+)$", log, re.MULTILINE)
            require(len(evidence) == 1 and int(evidence[0][1]) == calls
                    and int(evidence[0][0]) >= calls, "Lack of actual cross-domain call counts or inconsistent counts")
            if contract["guest"] == "cross-domain":
                require("  t7_cross_domain_add_one argument=7 result=8" in log.splitlines(), "The results of the cross-domain object do not match")
            else:
                trace = [line for line in log.splitlines() if line.startswith("  reentry ")]
                require(trace == ["  reentry A start depth=1", "  reentry B bounce depth=1",
                                  "  reentry A start depth=0"], "The real A→B→A call order is missing")
        if contract.get("guest") == "loop-mix":
            require(not rejection, "The long-cycle coverage scenario must be successful in all cases")
            require(any(row["kind"] == "invoke" for row in expected), "The long-cycle coverage scenario lacks object calls")
            trace = [line for line in log.splitlines() if line.startswith("  loop_mix ")]
            require(trace == ["  loop_mix rounds=100000 result=2019345769"], "The output of the long-cycle object does not match")
            require(all(int(row["native_instructions"]) >= 100000
                        for row in resources if row["kind"] == "invoke"), "No long-cycle object workload was observed")
        if contract.get("guest") == "object-effects":
            require(not rejection, "The object effect coverage scenarios must all be successful")
            calls = sum(row["kind"] == "invoke" for row in expected)
            require(calls > 0, "The object effect coverage lacks calls")
            effects = [line for line in log.splitlines() if line.startswith("object_effects_checked=")]
            require(effects == [f"object_effects_checked={calls} final_value=19"], "Lack of verification of actual ledger objects")
            trace = [line for line in log.splitlines() if line.startswith("  object update ")]
            require(len(trace) == 1 and re.fullmatch(r"  object update grant=(?:0|[1-9][0-9]*) before=7 after=19", trace[0]),
                    "The write output of the object does not match the expected value")
            require(f"kcalls={3 * calls} cross_domain_calls=0" in log.splitlines(), "The number of object creation/writing calls does not match")
            require(all(int(row["native_instructions"]) > 0 and int(row["gas_consumed"]) > 0
                        and int(row["hcalls"]) >= 2 for row in resources if row["kind"] == "invoke"),
                    "Actual execution resources for object calls are missing")
        if contract.get("guest") == "object-bulk":
            require(not rejection, "The batch read/write and overwrite scenarios for objects must all be successful")
            calls = sum(row["kind"] == "invoke" for row in expected)
            require(calls > 0, "Missing call for batch read/write overwrite of artifacts")
            effects = [line for line in log.splitlines() if line.startswith("object_bulk_checked=")]
            require(effects == [f"object_bulk_checked={calls} objects_per_call=2 bytes=8192 rounds=4"],
                    "Lack of verification of the actual ledger for the two missing object pages")
            trace = [line for line in log.splitlines() if line.startswith("  object bulk ")]
            require(trace == ["  object bulk objects=2 bytes=8192 rounds=4 checksum=705265093"],
                    "The verification values for batch read/write of objects do not match")
            counters = [line for line in log.splitlines() if line.startswith("kcalls=")]
            require(counters == [f"kcalls={4 * calls} cross_domain_calls=0"], "The number of objects called in batches does not match")
            # Each round performs one actual read and write per byte. Exact instruction counts depend on the
            # compiler.
            require(all(int(row["native_instructions"]) >= 8192 * 4 * 2
                        and int(row["gas_consumed"]) > 0 and int(row["hcalls"]) >= 2
                        for row in resources if row["kind"] == "invoke"), "Lack of workload for batch read-write of objects")
        # The rejection path lacks a terminal fallback count. A missing observation is not a measured zero.
        variants.append((semantic, resources))
    require(variants[0] == variants[1], "The summary of the paired transaction or resources is inconsistent")
    return {"transactions": len(expected), "semantic_equivalence": "partial",
            "timing_valid": False, "fallback_count": None if rejection else 0}
