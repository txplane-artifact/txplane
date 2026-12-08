import sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e07_g3_trace_build import guest_markers, sdk_markers, kernel_features, audit_kernel_probes
ROOT=Path(__file__).resolve().parents[4]

class TraceBuildTests(unittest.TestCase):
    def test_kernel_probe_selection_including_clean_control(self):
        self.assertEqual(kernel_features('', 'trace'), '')
        self.assertEqual(kernel_features('e07-reference-paths', 'off'), 'e07-reference-paths')
        self.assertEqual(kernel_features('e07-reference-paths', 'count'),
                         'e07-reference-paths,security-evidence,capacity-observation')
        self.assertEqual(kernel_features('e07-reference-paths', 'trace'),
                         'e07-reference-paths,e07-stage-trace')
        with self.assertRaises(ValueError): kernel_features('e07-reference-paths', 'unknown')

    def test_off_rejects_real_diagnostic_symbols_and_marker_instructions(self):
        import struct
        with tempfile.TemporaryDirectory() as d:
            work=Path(d)
            def image(word):
                data=bytearray(96);data[:6]=b'\x7fELF\x01\x01'
                struct.pack_into('<I',data,32,52);struct.pack_into('<HH',data,46,40,1)
                struct.pack_into('<10I',data,52,0,1,4,0xfc001000,92,4,0,0,4,0)
                struct.pack_into('<I',data,92,word);(work/'kernel.elf').write_bytes(data)
            image(0x13)
            (work/'kernel-symbols.txt').write_text('fc001000 00000004 t minikernel::security_evidence::call_enter_begin\n')
            with self.assertRaisesRegex(ValueError,'retains diagnostic'):audit_kernel_probes(work,'off')
            (work/'kernel-symbols.txt').write_text('fc001000 00000004 t minikernel::main\n')
            image(0x60500013)
            with self.assertRaisesRegex(ValueError,'retains diagnostic'):audit_kernel_probes(work,'off')
            image(0x13)
            self.assertEqual(audit_kernel_probes(work,'off',write_output=False)['status'],'PASS')
            self.assertFalse((work/'kernel-probe-audit.json').exists())
    def test_off_does_not_change_workspace(self):
        with tempfile.TemporaryDirectory() as d:
            work=Path(d);(work/'guest.rs').write_text('original');(work/'Cargo.toml').write_text('original')
            guest_markers(ROOT,work,False);sdk_markers(work/'Cargo.toml',False)
            self.assertEqual((work/'guest.rs').read_text(),'original')
            self.assertEqual((work/'Cargo.toml').read_text(),'original')
            self.assertFalse((work/'measurement.rs').exists())
    def test_trace_wraps_only_generated_rule(self):
        with tempfile.TemporaryDirectory() as d:
            work=Path(d);(work/'guest.rs').write_text('include!("rule.rs");')
            (work/'rule.rs').write_text('fn allows(x:u32)->bool { if x==0 { return false; } x>1 }')
            module=work/'modules/a';module.mkdir(parents=True)
            (module/'Cargo.toml').write_text('[features]\ndefault=["static-rule"]\nstatic-rule=[]\n')
            guest_markers(ROOT,work,True)
            self.assertIn('G3TraceGuard::<5>::measure(|| {',(work/'rule.rs').read_text())
            self.assertIn('default=["e07-stage-trace","static-rule"]',(module/'Cargo.toml').read_text())
            self.assertTrue((work/'measurement.rs').exists())
            self.assertTrue((work/'guest.rs').read_text().startswith('include!("measurement.rs");'))
            self.assertNotIn('mod measurement', (work/'guest.rs').read_text())
            self.assertNotIn('pub ', (work/'measurement.rs').read_text())
            self.assertIn('struct G3TraceGuard', (work/'measurement.rs').read_text())

    def test_trace_wraps_generic_mixed_rule(self):
        with tempfile.TemporaryDirectory() as d:
            work=Path(d);(work/'guest.rs').write_text('include!("rule.rs");')
            (work/'rule.rs').write_text("fn check<'a>(x: &'a [u8])->bool { !x.is_empty() }")
            guest_markers(ROOT,work,True)
            self.assertIn('G3TraceGuard::<5>::measure(|| {',(work/'rule.rs').read_text())

if __name__=='__main__':unittest.main()
