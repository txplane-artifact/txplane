"""Regressions for the E09 enrollment boundary, process pairing and frozen training recipe."""
from pathlib import Path
import json
import statistics
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import e09_cases as cases
import e09_executor as executor
import e09_holdout as holdout
from e09_study_report import combine_holdouts, coverage


class E09Studies(unittest.TestCase):
    def test_timing_sources_bind_native_policy_and_link_layout_in_both_layouts(self):
        import e09_timing_build as build
        files = {f"{folder}/{name}.py": name for folder in ("scripts", "scripts/build_tools")
                 for name in ("native_build_policy", "native_link_layout")}
        with patch.object(build, "source_identity", return_value=files):
            self.assertEqual(build.compilation_sources(Path("/source")), files)

    def test_executor_reuse_compares_effective_recipe_not_helper_revision(self):
        import copy
        import e09_timing_build as build
        from build_tools.native_build_policy import native_policy
        root=Path('/current-checkout')
        argv,overrides=build.compilation_recipe(root,'software-mmu')
        flags={'CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS':'-Copt-level=3'}
        record=dict(command=argv,backend='software-mmu',diagnostics=False,profile_overrides=overrides,
            effective_rustflags_environment=flags,native_build_policy=native_policy(),pgo_flags=[])
        with patch.object(build,'configured_environment',return_value=flags):
            build.verify_current_recipe(root,record)
            pgo=copy.deepcopy(record);pgo['pgo_flags']=['-C','profile-use=/original/profile.profdata']
            pgo['effective_rustflags_environment'][next(iter(flags))]+=' -C profile-use=/original/profile.profdata'
            build.verify_current_recipe(root,pgo)
            pgo['profile_overrides']['CARGO_PROFILE_RELEASE_LTO']='false'
            with self.assertRaisesRegex(ValueError,'current effective compiler recipe'):
                build.verify_current_recipe(root,pgo)

    def test_manifest_capabilities_and_operation_identities(self):
        self.assertEqual(len(cases.DEFAULT_SERVICE), 6)
        for case in ("E09-ORDERBOOK","E09-BRIDGE-CALL","E09-ELECTION","E09-PREDICTION-MARKET","E09-SWAP-AGGREGATOR"):
            self.assertIn(case, cases.PRIMARY)
        self.assertNotIn("E09-COIN-SPLIT-MERGE", cases.PRIMARY)
        self.assertIn("E09-COIN-SPLIT-MERGE", cases.SEQUENCE_CASES)
        for case, ops in cases.PRIMARY.items():
            row = cases.CATALOG[case]
            spec = json.loads((cases.BASE / row["application"]["spec"]).read_bytes())
            self.assertTrue(ops and set(ops) <= set(holdout.successful(spec)), case)
        self.assertEqual(cases.members("E09-BRIDGE"), ("app_bridge","app_bridge_destination"))

    def test_full_coverage_uses_service_receipts_and_the_functional_only_coin_reference(self):
        import shutil
        import e09_study_report as report
        coin = 'E09-COIN-SPLIT-MERGE'
        ready = {case for case, row in cases.CATALOG.items() if row['status'] == 'ready'}
        self.assertEqual(ready - cases.PRIMARY.keys(), {coin})
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)
            for case in ready:
                dst = out/'artifacts'/case
                dst.mkdir(parents=True)
                shutil.copyfile(cases.BASE/cases.CATALOG[case]['application']['spec'], dst/'spec.json')
            report.write(out/'artifacts'/coin/'manifest.json', dict(source_commit='fixture',
                         artifacts={'kernel.elf':'fixture'}, options={'memory_backend':'software-mmu'}))
            report.write(out/'reference'/coin/'result.json', {'fixture': True})
            report.write(out/'reference'/coin/'verification.json', {'fixture': True})
            service = dict(rows=[dict(case=c, backend='software-mmu', median_service_ns=1, primary_operations=ops)
                                 for c, ops in cases.PRIMARY.items()])
            with patch('experiment_hooks.export_e09_apps_paper'):
                report.application(out, list(cases.PRIMARY), service, functional_only=[coin])
            coverage = report.read(out/'application-coverage.json')['cases']
            self.assertEqual({r['case'] for r in coverage if r['status']=='verified'}, ready)
            single, = [r for r in coverage if r['case'] == coin]
            self.assertEqual(single['evidence_runs'], ['reference/'+coin+'/result.json'])
            self.assertEqual((single['service_ns'], single['batch_tps']), ({}, []))
            inputs = report.read(out/'application-inputs.json')
            self.assertEqual(inputs['batches'], [])
            self.assertEqual(inputs['functional_references'], report.functional_references(out, [coin]))
            # Replay cannot claim the stored coverage if the native reference is missing.
            (out/'reference'/coin/'result.json').unlink()
            with self.assertRaises(FileNotFoundError):
                report.functional_references(out, [coin])

    def test_migrated_cases_mark_related_foundation_training(self):
        _, study = cases.study("E09-PGO-HOLDOUT")
        training = set(study["training"]["cases"])
        expected = {
            "E09-POLICY-TRANSFER": {"business-coin-transfer-1", "business-coin-transfer-3"},
            "E09-MERKLE-CLAIM": {"function-known-pair"},
            "E09-VERSIONED-CONFIG": set(),
            "E09-LIQUIDATION-CALLBACK": set(),
            "E09-SMART-WALLET": set(), "E09-PRICE-ORACLE": set(), "E09-CDP-STABLECOIN": set(),
            "E09-PERPS": set(), "E09-CHAIN-GAME": set(),
        }
        for case, overlap in expected.items():
            with self.subTest(case=case):
                self.assertIn(case, cases.PRIMARY)
                aliases = cases.CATALOG[case]["application"]["training_aliases"]
                self.assertEqual(training.intersection(aliases), overlap)

    def test_two_markets_consume_one_deployed_oracle(self):
        oracle = "app_price_oracle"
        stable, perps = "app_cdp_stablecoin", "app_perps"
        shared = json.loads((cases.BASE / "expected/price_oracle-v1.json").read_bytes())
        self.assertEqual(shared["members"], [oracle, stable, perps])
        self.assertEqual(shared["dependencies"], {stable: [oracle], perps: [oracle]})
        feed, = [o for o in shared["objects"] if o.get("definer") == oracle]
        for case, market in [("E09-CDP-STABLECOIN", stable), ("E09-PERPS", perps)]:
            with self.subTest(case=case):
                spec = json.loads((cases.BASE / cases.CATALOG[case]["application"]["spec"]).read_bytes())
                self.assertEqual(cases.members(case), (market, oracle))
                self.assertEqual([o for o in spec["objects"] if o.get("definer") == oracle], [feed])
                consumer = cases.toml(cases.BASE / "contracts/modules" / market / "Cargo.toml")
                imports = consumer["package"]["metadata"]["txplane"]["contract_manifest"]["call_imports"]
                self.assertEqual([(i["target_contract"], i["target_entry_id"]) for i in imports],
                                 [("self::" + oracle, 0)])
                reads = [s["expect"] for s in shared["steps"] if s.get("module") == market
                         and s["entry"] == "quote" and "failure" not in s["expect"]]
                self.assertEqual([(r["calls"], r["events"]) for r in reads],
                                 [(1, [[8, 7, 200]]), (1, [[8, 7, 220]])])

    def test_compact_artifact_reuse_follows_only_matching_build_receipts(self):
        from e09_timing import artifact_origin
        with tempfile.TemporaryDirectory() as d:
            full = Path(d)/"build"
            copy = Path(d)/"copy"
            full.mkdir()
            copy.mkdir()
            manifest = {"schema_version": 2, "key":"original"}
            executor.write(full/"manifest.json", manifest)
            executor.write(full/"source.json", {})
            receipt = dict(directory=str(full), manifest_sha256=executor.sha(full/"manifest.json"))
            executor.write(copy/"origin.json",receipt)
            self.assertEqual(artifact_origin(copy,manifest),full)
            executor.write(full/"manifest.json",dict(manifest,key="other"))
            with self.assertRaisesRegex(ValueError,"manifest differs"):
                artifact_origin(copy,manifest)

    def test_kernel_image_separates_vm_bytes_from_symbol_metadata(self):
        header = struct.pack("<16sHHIIIIIHHHHHH", b"\x7fELF\x01\x01\x01", 2, 243, 1, 0x1000, 52, 0, 0, 52, 32, 1, 0, 0, 0)
        segment = struct.pack("<8I", 1, 84, 0x1000, 0x1000, 4, 16, 5, 4)
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"kernel.elf"
            def identity(code, trailer):
                path.write_bytes(header + segment + code + trailer)
                return holdout.kernel_image_sha256(path)
            base = identity(b"RV32", b"temporary-a")
            self.assertEqual(base, identity(b"RV32", b"temporary-b"))
            self.assertNotEqual(base, identity(b"RV33", b"temporary-a"))
            broken = bytearray(header + segment + b"RV32")
            broken[24] ^= 4
            path.write_bytes(broken)
            self.assertNotEqual(base, holdout.kernel_image_sha256(path))

    def test_balanced_schedule_even_and_odd(self):
        phases = [("calibration",2),("measurement",5)]
        plan = holdout.schedule(["x","y"],["soft","host"],phases,31)
        self.assertEqual(plan,holdout.schedule(["x","y"],["soft","host"],phases,31))
        for case in ("x","y"):
            for backend in ("soft","host"):
                matched = [x for x in plan if x[0]=="measurement" and x[2:4]==(backend,case)]
                orders = [a[4]+b[4] for a,b in zip(matched[::2],matched[1::2])]
                self.assertLessEqual(abs(orders.count("AB")-orders.count("BA")),1)

    def test_paired_success_sums_with_input_variants_and_regression(self):
        protocol = dict(cases=["x1","x2","y"],backends=["sw"],blocks=3,calibration_blocks=1,
                        smoke=False,bootstrap_draws=100,seed=7)
        protocol["order"] = holdout.schedule(protocol["cases"],["sw"],[("calibration",1),("measurement",3)],7)
        cohort = dict(cases={c:dict(family="x" if c.startswith("x") else c,category="dex",exclusion=None,
                             weight=2 if c=="x2" else 1,success_operations=["fill","cancel"]) for c in protocol["cases"]})
        records = []
        times = {"x1":(60,10),"x2":(15,10),"y":(10,20)}
        for phase,block,backend,case,arm in protocol["order"]:
            off,on = times[case]
            ns = off if phase=="calibration" or arm=="A" else on
            ops = [dict(operation=k,status="Committed",elapsed_ns=ns) for k in ("fill","cancel")]
            ops.append(dict(operation="reject",status="Rejected",elapsed_ns=5000))
            records.append(dict(phase=phase,block=block,backend=backend,case=case,arm=arm,
                                semantic_sha256=case, operations=ops))
        result=holdout.summarize(records,cohort,protocol)
        x,y=result["rows"]
        self.assertEqual((x["speedup"],x["ci95"],x["calibration_aa"]),(3,[3,3],[1]))
        self.assertEqual(y["direction"],"regression")
        self.assertAlmostEqual(result["aggregate"][0]["geomean"],statistics.geometric_mean([3,.5]))
        self.assertGreater(result["windows"][0]["sequence_ns"],result["windows"][0]["success_ns"])
        with self.assertRaisesRegex(ValueError,"paired observations"):
            holdout.summarize(records[:-1],cohort,protocol)
        records[-1]["semantic_sha256"]="changed-gas"
        with self.assertRaisesRegex(ValueError,"business results"):
            holdout.summarize(records,cohort,protocol)

    def test_incremental_report_keeps_blocks_within_each_collection(self):
        def batch(case, factor):
            protocol = dict(cases=[case], pgo=True, host={"name":"bench"}, backends=["sw"], blocks=3,
                            calibration_blocks=1, bootstrap_draws=200, seed=3, smoke=False, executor_sha256="frozen")
            protocol["order"] = holdout.schedule([case], ["sw"], [("calibration",1),("measurement",3)], 3)
            entry = dict(family=case, category=case, exclusion=None, weight=1, success_operations=["pay"],
                         members=[case], kernel_sha256=case, kernel_image_sha256="kernel")
            rows = []
            for phase,block,backend,_,arm in protocol["order"]:
                ns = 20 * (factor[block] if phase == "measurement" and arm == "A" else 1)
                obs = dict(operation="pay", status="Committed", elapsed_ns=ns)
                rows.append(dict(phase=phase, block=block, backend=backend, case=case,
                                 arm=arm, semantic_sha256=case, operations=[obs]))
            return protocol, dict(tuning_cases=[], cases={case:entry}), rows
        x, y = batch("x",[1,1,4]), batch("y",[4,1,1])
        combined = combine_holdouts([x,y])
        self.assertEqual([r["contract"] for r in combined["rows"]], ["x","y"])
        self.assertEqual(combined["aggregate"][0]["geomean"], 1)
        self.assertGreater(combined["aggregate"][0]["ci95"][1], 1)
        x[0]["calibration_only"] = True
        pilot = combine_holdouts([x])
        self.assertEqual(pilot["phase"], "off/off pilot")
        self.assertEqual(pilot["rows"][0]["paired_off_over_off"], [1,1,4])
        with self.assertRaisesRegex(ValueError, "pilot"):
            combine_holdouts([x,y])
        x[0]["calibration_only"] = False
        y[0]["calibration_only"] = False
        with self.assertRaisesRegex(ValueError, "duplicate contract"):
            combine_holdouts([x,x])
        y[1]["tuning_cases"].append("x")
        with self.assertRaisesRegex(ValueError, "tuning"):
            combine_holdouts([x,y])
        y[1]["tuning_cases"].clear()
        y[0]["executor_sha256"] = "different"
        with self.assertRaisesRegex(ValueError, "frozen executor"):
            combine_holdouts([x,y])

    def test_training_list_and_weights_are_explicit(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"training.toml"
            for text in ('cases=["unknown"]','cases=["x","x"]','cases=["x"]\nweights={x=0}'):
                f.write_text('[training]\nrounds=1\n'+text)
                with self.assertRaises(ValueError):
                    executor.recipe(f,["x","y"])
            f.write_text('[training]\ncases=["y"]\nrounds=1\nweights={y=3}')
            self.assertEqual(executor.recipe(f,["x","y"])["weights"],{"y":3})

    def test_guest_collision_and_coverage_without_performance(self):
        cohort={"cases":{"X":{"exclusion":None}}}
        artifacts={"X":{"manifest":{"artifacts":{"kernel.elf":"kernel","smoke.bpa":"same"}},
                        "spec":{"steps":[{"name":"ok","expect":"commit"}]}}}
        trained={"backends":{"host":{"inputs":{"base":{"bpa_sha256":"same"}}}}}
        with tempfile.TemporaryDirectory() as tmp:
            artifacts["X"]["path"] = Path(tmp)
            spec = Path(tmp)/"spec.json"
            spec.write_text(json.dumps(artifacts["X"]["spec"]))
            cohort["cases"]["X"]["spec_sha256"] = executor.sha(spec)
            self.assertEqual(holdout.bind_guests(cohort,artifacts,trained),[])
        self.assertIn("training",cohort["cases"]["X"]["exclusion"])
        with tempfile.TemporaryDirectory() as d:
            inputs=dict(catalog={"X":dict(contract="x-v1",spec_sha256="spec",category="test",description="test",limits="limited")},
                batches=[{"X":dict(contract="x-v1",spec_sha256="spec",state="verified",operations=["ok"],
                                   batch_tps=[],run_id="run")}])
            coverage(Path(d),inputs)
            row=json.loads((Path(d)/"application-coverage.json").read_bytes())["cases"][0]
            self.assertEqual((row["status"],row["service_ns"],row["batch_tps"]),("verified",{},[]))
            inputs["catalog"]["A"] = dict(inputs["catalog"]["X"])
            coverage(Path(d),inputs)
            formats = ["application-coverage.json","application-coverage.tsv"]
            first = [(Path(d)/name).read_bytes() for name in formats]
            coverage(Path(d), json.loads(json.dumps(inputs,sort_keys=True)))
            self.assertEqual(first,[(Path(d)/name).read_bytes() for name in formats])
            inputs["batches"][0]["X"]["spec_sha256"]="different"
            with self.assertRaisesRegex(ValueError,"version"):
                coverage(Path(d),inputs)


if __name__ == "__main__":
    unittest.main()
