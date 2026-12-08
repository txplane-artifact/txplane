"""Loader evidence must not silently fall back to whole-transaction timing."""
import copy
import hashlib
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e05_func import module_load_metrics


class ModuleLoadTests(unittest.TestCase):
    def fixture(self):
        payload=b"test ELF payload"
        artifact=bytearray(40)+payload
        struct.pack_into("<II",artifact,28,40,len(payload))
        sha=lambda b:hashlib.sha256(b).hexdigest()
        return {"admissions":[{"artifact_hex":artifact.hex()}],"function_sha256":sha(artifact),
            "module_load":{"schema":"txplane.e05.function.module-load.v1",
                "boundary":"execution_code::load","artifact_sha256":sha(artifact),
                "payload_sha256":sha(payload),"samples":[
                    dict(iteration=i,cache_state=state,elapsed_ns=duration,module_links=1,
                        image_sha256=sha(b"image"),image_bytes=4096,entry=0)
                    for i,(cold,warm) in enumerate(((30,3),(10,1),(20,2)))
                    for state,duration in (("cold",cold),("warm",warm))]}}

    def test_separate_cold_and_cached_medians(self):
        measured=module_load_metrics(self.fixture())
        self.assertEqual(measured["module_load_ns"],20)
        self.assertEqual(measured["module_load_cached_ns"],2)

    def test_required_evidence_cannot_be_replaced_by_transaction_time(self):
        with self.assertRaisesRegex(ValueError,"missing independent"):
            module_load_metrics({"first_call_ns":2000})
        self.assertIsNone(module_load_metrics({},legacy=True)["module_load_ns"])

    def test_wrong_payload_missing_trials_zero_time_and_cache_drift_rejected(self):
        for mutation in (
            lambda v:v.update(payload_sha256="00"*32),
            lambda v:v["samples"].pop(),
            lambda v:v["samples"][0].update(elapsed_ns=0),
            lambda v:v["samples"][1].update(module_links=2),
            lambda v:v["samples"][1].update(image_sha256="00"*32),
        ):
            with self.subTest(mutation=mutation):
                fixture=copy.deepcopy(self.fixture())
                mutation(fixture["module_load"])
                with self.assertRaises(ValueError):module_load_metrics(fixture)


if __name__=="__main__":unittest.main()
