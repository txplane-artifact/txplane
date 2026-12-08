import copy
import hashlib
import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from e06_diagnostics import guest_cost, host_path, stage_observation, validate


def sequence():
    digest = hashlib.sha256(b"abc").hexdigest()
    mix = {"kernel_steps":10}
    guest = {"schema":"txplane.guest-cost-counts.v1", "classification":"kernel-rx-symbol-exclusive-pc-v1",
        "error":None, "kernel_steps":10, "unclassified_steps":4,
        "regions":[{"start":16,"end":24,"family":"auth","symbol":"minikernel::grant::f","steps":6}]}
    funcs = {"error":None, "calls":[{"sha256":[{"hcall_id":0x83000001,"input_hex":"616263","output_hex":digest}]}]}
    stages = {"schema":"txplane.e06-stage-observation.v1",
        "scope":"real VM boundary events and inclusive operation spans; records are diagnostic and not additive",
        "error":None,
        "required":["entry/ecall","domain/frame","auth/Grant","view/map","copy/materialize",
            "effect/commit/abort","reclaim/reset","eviction/rebuild"],
        "records":[{"stage":"entry/ecall","calls":1,"completed":0,"failed":0,"span_samples":0,
            "total_ns":0,"min_ns":None,"max_ns":0,"bytes":0,"pages":0,"cache_hits":0,"cache_misses":0}],
        "unobserved":["domain/frame","auth/Grant","view/map","copy/materialize","effect/commit/abort",
            "reclaim/reset","eviction/rebuild"],
        "unavailable":["exclusive guest wall time per stage","hardware PTE/TLB cycles","physical reclaimed bytes per transaction"]}
    native = {"schema":"txplane.e06-host-path.v1", "service":"host_call::compute::host_call_sha256_impl",
        "equivalence_scope":"operation","semantic_equivalence":"partial", "science_pass":False,
        "samples_per_case":32,"batch_size":32,"warmup_operations":8,"independent_processes":1,
        "cpu_clock":"CLOCK_THREAD_CPUTIME_ID","wall_clock":"std::time::Instant",
        "cases":[{"input_hex":"616263","output_hex":digest,
            "matches":[{"transaction_id":2,"role":"measure","call_index":0,"service_index":0}],
            "samples":[{"wall_ns":1000,"thread_cpu_ns":1500} for _ in range(32)]}]}
    reset = {"schema":"txplane.e06-reset-observation.v1",
        "scope":"post-reclaim VM authority/container snapshot; retained immutable caches excluded",
        # Deployment is ledger-only and has no VM reclaim/reset observation.
        "transactions":[{"transaction_id":2,"counts":[{"name":"views","value":0}]}],
        "unavailable":["physical reclaimed bytes","OS/CPU cache state"]}
    return {"diagnostic":True,"cell_id":"test","sequence_id":"seq","kernel_sha256":"ab"*32,
        "execution_request":{"configuration":{"e06_diagnostics":{"kernel_symbols":{"path":"symbols","sha256":"cd"*32}}}},
        "transactions":[{"role":"deploy","receipt":{"transaction_id":1}}, {"role":"measure","receipt":{"transaction_id":2,
            "workload_observation":{"guest_cost":guest,"instruction_mix":mix,"function_invocations":funcs,
                "stage_observation":stages}}}],
        "e06_host_path":native, "e06_reset_observation":reset}


class FineDiagnosticsTests(unittest.TestCase):
    def test_valid_counts_and_independent_service_oracle(self):
        result = validate(sequence())
        self.assertEqual(result["guest"][0]["families"], {"auth":6})
        self.assertEqual(result["stages"][0]["records"][0]["stage"], "entry/ecall")
        self.assertFalse(result["science_pass"])

    def test_missing_overlapping_unreconciled_guest_counts_are_rejected(self):
        for change in (
            lambda g:g.update(unclassified_steps=0), lambda g:g.update(error="overflow"),
            lambda g:g.update(regions=[]), lambda g:g["regions"].append(copy.deepcopy(g["regions"][0])),
            lambda g:g["regions"][0].update(steps=True), lambda g:g["regions"][0].update(end=17),
            lambda g:g["regions"][0].update(family="guess")):
            seq = sequence(); tx = seq["transactions"][1]
            change(tx["receipt"]["workload_observation"]["guest_cost"])
            with self.assertRaises(ValueError): guest_cost(tx)

    def test_native_digests_identity_samples_and_scope_cannot_be_forged(self):
        for change in (
            lambda n:n.update(semantic_equivalence="full"), lambda n:n.update(cases=[]),
            lambda n:n["cases"].append(copy.deepcopy(n["cases"][0])),
            lambda n:n["cases"][0].update(input_hex="00"), lambda n:n["cases"][0].update(output_hex="00"*32),
            lambda n:n["cases"][0]["matches"][0].update(transaction_id=9),
            lambda n:n["cases"][0]["samples"].pop(), lambda n:n["cases"][0]["samples"][0].update(wall_ns=True),
            lambda n:n.update(independent_processes=32)):
            seq=sequence(); change(seq["e06_host_path"])
            with self.assertRaises(ValueError): host_path(seq)

    def test_no_sha_service_means_no_host_baseline_coverage(self):
        seq=sequence()
        seq["transactions"][1]["receipt"]["workload_observation"]["function_invocations"]["calls"]=[]
        seq["e06_host_path"]["cases"]=[]
        self.assertEqual(host_path(seq)["cases"], [])
        seq["diagnostic"]=False
        with self.assertRaises(ValueError): validate(seq)

    def test_stage_boundaries_cannot_be_relabelled_or_filled_with_negative_time(self):
        seq = sequence()
        value = seq["transactions"][1]["receipt"]["workload_observation"]["stage_observation"]
        value["records"][0]["stage"] = "whole-vm"
        with self.assertRaises(ValueError): stage_observation(seq["transactions"][1])
        value["records"][0]["stage"] = "entry/ecall"
        value["records"][0]["total_ns"] = -1
        with self.assertRaises(ValueError): stage_observation(seq["transactions"][1])

    def test_reset_observation_does_not_accept_synthetic_deploy_row(self):
        seq = sequence()
        seq["e06_reset_observation"]["transactions"].insert(
            0, {"transaction_id": 1, "counts": [{"name": "views", "value": 0}]})
        with self.assertRaises(ValueError): validate(seq)


if __name__ == "__main__": unittest.main()
