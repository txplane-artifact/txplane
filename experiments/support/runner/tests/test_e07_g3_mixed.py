import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e07_g3_mixed import matrix,validate,data_objects,root_payload,compute
from e07_g3_mixed_replay import portable_inputs
from e07_g3_mixed_trace import packet_size
from e07_g3_build_profile import workspace
from e05_build import reject_build_overrides
import struct
import tempfile
import json
from unittest.mock import patch

class MixedTests(unittest.TestCase):
    def test_ofat_and_capacity(self):
        points=matrix();self.assertEqual(len(points),36)
        for p in points:
            validate(p['S'],p['R'],p['N'])
            self.assertLessEqual(sum((p['S']!=1024,p['R']!=1,p['N']!=1)),1)
        self.assertEqual(sum('S' in p['axes'] for p in points),15)
        self.assertEqual(sum('R' in p['axes'] for p in points),13)
        self.assertEqual(sum('N' in p['axes'] for p in points),10)
        self.assertEqual(max(p['N'] for p in points),32)
    def test_all_calls_use_latest_object_data_and_one_fixed_abi(self):
        for s in (64,1024,1048576):
            data=data_objects(s,2)
            raw=bytes.fromhex(root_payload(data,1,32,2));self.assertEqual(len(raw),272)
            w=struct.unpack('<68I',raw);nonce=w[3]
            base=sum(x for b in data for x, in struct.iter_unpack('<I',b))&0xffffffff
            for i in range(32):self.assertEqual(w[4+i],compute(base^(nonce+i),1))
            bad=struct.unpack('<68I',bytes.fromhex(root_payload(data,1,32,2,bad_call=31)))
            self.assertEqual([i for i in range(68) if bad[i]!=w[i]],[35])
            self.assertEqual(w[36:], (0,)*32)
    def test_prefix_stable_and_no_worst_case_payload(self):
        a=data_objects(64,0);b=data_objects(1024,0)
        self.assertTrue(all(y[:len(x)]==x for x,y in zip(a,b)))
        self.assertEqual(sum(map(len,a)),64)
        with self.assertRaises(Exception):validate(1024,1,65)

    def test_moving_evidence_changes_only_artifact_location(self):
        a=dict(artifacts=dict(kernel=dict(path='/old/kernel.elf',sha256='abc')),seed=1)
        b=dict(artifacts=dict(kernel=dict(path='/new/kernel.elf',sha256='abc')),seed=1)
        self.assertEqual(portable_inputs(a),portable_inputs(b))
        b['artifacts']['kernel']['sha256']='changed'
        self.assertNotEqual(portable_inputs(a),portable_inputs(b))
        b['artifacts']['kernel']=dict(path='/new/wrong.elf',sha256='abc')
        self.assertNotEqual(portable_inputs(a),portable_inputs(b))
        self.assertEqual(a['artifacts']['kernel']['path'],'/old/kernel.elf')

    def test_actual_canonical_host_extent_includes_distributed_facts(self):
        self.assertEqual(packet_size(64),377)
        self.assertEqual(packet_size(1024),1341)
        self.assertEqual(packet_size(65536),65857)
        self.assertEqual(packet_size(1048576),1048897)

    def test_selected_toolchain_changes_both_linker_and_sysroot(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'.cargo').mkdir();(p/'.platform').mkdir()
            (p/'Cargo.toml').write_text('[profile.release]\nopt-level="z"\nlto=false\n')
            (p/'.platform/riscv32im-unknown-linux-musl.json').write_text(json.dumps(dict(features='')))
            cfg=p/'.cargo/config.toml'
            cfg.write_text('linker="/opt/riscv32g-musl-new/bin/riscv32-linux-musl-gcc"\nrustflags=["-C","link-arg=--sysroot=/opt/riscv32g-musl-new/riscv32-linux-musl"]\n')
            with patch.dict('os.environ',dict(RISCV_TOOLCHAIN='/opt/selected-musl')):
                workspace(p)
            self.assertNotIn('/opt/riscv32g-musl-new',cfg.read_text())
            self.assertIn('/opt/selected-musl/bin/riscv32-linux-musl-gcc',cfg.read_text())
            self.assertIn('--sysroot=/opt/selected-musl/riscv32-linux-musl',cfg.read_text())

    def test_only_g3_registered_toolchain_override_is_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            kit = Path(tmp)
            with patch.dict('os.environ', dict(RISCV_TOOLCHAIN=tmp), clear=True):
                with self.assertRaisesRegex(ValueError, 'RISCV_TOOLCHAIN'):
                    reject_build_overrides()
                linker = kit/'bin/riscv32-linux-musl-gcc'
                linker.parent.mkdir()
                linker.touch(mode=0o755)
                reject_build_overrides()
                with patch.dict('os.environ', dict(RUSTFLAGS='-C opt-level=0')):
                    with self.assertRaisesRegex(ValueError, 'RUSTFLAGS'):
                        reject_build_overrides()

if __name__=='__main__':unittest.main()
