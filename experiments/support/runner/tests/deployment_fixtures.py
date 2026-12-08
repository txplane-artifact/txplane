"""Synthetic deployment evidence for tests of the workload consumers."""
from domain_oracle import member_artifacts


def member_publication(digest="ab" * 32, *, market=False):
    members = ("market", "market_burn") if market else ("bench", "state", "depth0", "depth1", "depth2", "depth3")
    declarations = {"market": [[7, 0x80000000]]} if market else {
        "state": [[7, 0x80000000]], "depth3": [[1, 0x80000001]]}
    artifacts = member_artifacts(digest, members)
    return {"type_identity_scheme": "code-local-v1", "type_protocol": "defined-writer-v1",
            "bpa_sha256": digest, "member_artifact_ids": artifacts, "deployed_type_bindings": [
                {"name": name, "artifact_id": artifacts[name], "type_bindings": declarations.get(name, []),
                 "create_set": [deployed for _, deployed in declarations.get(name, [])]} for name in members]}


def scan_publication(separate):
    return {"type_identity_scheme": "code-local-v1", "type_protocol": "defined-writer-v1",
            "input_type_binding": {"defining_member": "entryprobe" if separate else "group_callee",
                                   "defining_artifact": 100, "local_type_id": 1, "deployed_type_id": 0x80000000,
                                   "create_set": [0x80000000] if separate else [0x80000000, 0x80000001]}}
