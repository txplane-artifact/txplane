"""Read legacy ABI3 calls from either supported observation envelope.

V2 adds separately captured ABI4 borrowed ranges. An envelope version is not
an invocation ABI: legacy oracles must never reinterpret those ranges as a
contiguous V3 input. Rule-specific checks remain with each existing oracle.
"""
from t6_scan import require


def legacy_security_calls(evidence):
    require(isinstance(evidence, dict), "missing SECURITY observation")
    schema = evidence.get("schema")
    require(schema in ("txplane.security-invocations.v1", "txplane.security-invocations.v2"),
            "unknown SECURITY observation")
    require(evidence.get("error") is None, "incomplete SECURITY observation")
    calls = evidence.get("calls")
    require(isinstance(calls, list), "missing SECURITY call list")
    for call in calls:
        require(isinstance(call, dict) and isinstance(call.get("input_hex"), str)
                and call.get("borrowed") is None,
                "legacy SECURITY oracle requires an actual contiguous ABI3 input")
        require(schema.endswith(".v1") or "borrowed" in call,
                "V2 SECURITY invocation is missing its ABI discriminator")
    return calls
