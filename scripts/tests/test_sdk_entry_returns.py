"""Compile and execute the actual scalar EntryReturn encoder at the host boundary."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import script_test_paths

ROOT = script_test_paths.ROOT
ENCODER = ROOT / 'sdk-and-tools/crates/txplane-runtime/src/call/entry_return.rs'


class EntryReturnTests(unittest.TestCase):
    def test_scalar_tuple_wire_and_protocol_boundary(self):
        with tempfile.TemporaryDirectory(prefix='txplane-entry-return-') as directory:
            root = Path(directory)
            (root / 'src').mkdir()
            (root / 'src/main.rs').write_text('fn main() {}\n')
            # Resolve the encoder's real ABI dependency through Cargo rather
            # than fabricating constants or selecting an arbitrary cached rlib.
            (root / 'Cargo.toml').write_text(f"""[package]
name = "txplane-entry-return-regression"
version = "0.0.0"
edition = "2021"
[workspace]
[dependencies]
txplane_abi = {{ path = {json.dumps(str(ROOT / 'common/txplane_abi'))} }}
""")
            manifest = str(root / 'Cargo.toml')
            lock = subprocess.run(['cargo', 'generate-lockfile', '--offline',
                                   '--manifest-path', manifest], capture_output=True, text=True)
            self.assertEqual(lock.returncode, 0, lock.stderr)
            for count in (2, 4, 5, 128, 129):
                with self.subTest(count=count):
                    values = ','.join(f'{i + 0x01020300}u32' for i in range(count))
                    source = f'''#![recursion_limit="256"]
mod entry_adapter {{
    // The production encoder also implements dynamic bytes. This fixture
    // exercises scalar tuples only; fail if it unexpectedly takes that path.
    pub fn native_return_bounded_bytes(_: &[u8], _: u32) -> ! {{
        unreachable!("dynamic bytes are outside the scalar return fixture")
    }}
}}
mod call {{
    pub const ENTRY_SCALAR_LIMIT: usize = txplane_abi::suite::stable_v1::resource_budget::ABI_POSITIONS_PER_DIRECTION as usize;
    fn return_value(bytes: &[u8]) -> ! {{ std::panic::panic_any(bytes.to_vec()) }}
    #[path={json.dumps(str(ENCODER))}] pub mod entry_return;
}}
use call::entry_return::EntryReturn;
fn main() {{
    std::panic::set_hook(Box::new(|_| {{}}));
    let output = std::panic::catch_unwind(|| ({values}).return_from_entry()).unwrap_err();
    let bytes = output.downcast::<Vec<u8>>().unwrap();
    assert_eq!(bytes.len(), {count} * 4);
    for (index, word) in bytes.chunks_exact(4).enumerate() {{
        assert_eq!(word, (index as u32 + 0x01020300).to_le_bytes());
    }}
}}
'''
                    (root / 'src/main.rs').write_text(source)
                    result = subprocess.run([sys.executable, '-B', str(ROOT/'scripts/txplane-build.py'), 'run', 'cargo', 'build', '--offline', '--locked', '--quiet',
                                             '--manifest-path', manifest, '--target-dir', str(root / 'target')],
                                            capture_output=True, text=True)
                    if count == 129:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn('return_from_entry', result.stderr)
                        self.assertNotIn('E0433', result.stderr)
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        subprocess.run([str(root / 'target/debug/txplane-entry-return-regression')], check=True)


if __name__ == '__main__':
    unittest.main()
