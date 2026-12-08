"""Compile the real PIC formatter; only the final KCALL sink is substituted."""
from pathlib import Path
import subprocess
import tempfile
import unittest

import script_test_paths

ROOT = script_test_paths.ROOT
PRINT = ROOT / "sdk-and-tools/crates/txplane-runtime/src/runtime/print.rs"


class PicArgLifetimeTests(unittest.TestCase):
    def compile(self, body, run=False):
        with tempfile.TemporaryDirectory(prefix="sdk-print-lifetime-") as directory:
            path = Path(directory)
            source = '''
mod call {
    pub fn emit_event(_: u32, _: &[u8], payload: &[u8]) -> Result<(), ()> {
        std::print!("{}", std::str::from_utf8(payload).unwrap());
        Ok(())
    }
    pub fn panic(_: u32, _: &[u8]) -> ! { panic!("unexpected KCALL failure") }
}
#[path = "''' + str(PRINT) + '''"] mod formatter;
use formatter::{PicArg, _print_fmt, _println_fmt};
fn main() { ''' + body + " }"
            (path / "main.rs").write_text(source)
            result = subprocess.run(
                ["rustc", "--edition=2021", "-Awarnings", str(path / "main.rs"),
                 "-o", str(path / "formatter")], capture_output=True, text=True, timeout=60)
            if run:
                self.assertEqual(result.returncode, 0, result.stderr)
                return subprocess.run([str(path / "formatter")], capture_output=True,
                                      text=True, check=True, timeout=10).stdout
            return result

    def test_string_cannot_be_dropped_before_formatting(self):
        result = self.compile('let text = String::from("alive"); '
                              'let arg = PicArg::from(text.as_str()); '
                              'drop(text); _print_fmt("{}", &[arg]);')
        self.assertNotEqual(result.returncode, 0, "dangling PicArg accepted")
        self.assertIn("E0505", result.stderr)

    def test_byte_buffer_cannot_be_mutated_before_formatting(self):
        result = self.compile('let mut bytes = vec![b\'a\']; '
                              'let arg = PicArg::from(bytes.as_slice()); '
                              'bytes[0] = 255; _print_fmt("{}", &[arg]);')
        self.assertNotEqual(result.returncode, 0, "borrowed UTF-8 can be invalidated")
        self.assertIn("E0502", result.stderr)

    def test_borrowed_and_owned_arguments_format_synchronously(self):
        output = self.compile('let text = String::from("alive"); '
                              '_print_fmt("{} {} {} {} {}", &['
                              'PicArg::from(text.as_str()), PicArg::from(42u64), '
                              'PicArg::from(-9i64), PicArg::from(true), '
                              'PicArg::from(&[255u8][..])]);', run=True)
        self.assertEqual(output, "alive 42 -9 true <bin>")

    def test_format_helpers_accept_slices_and_empty_arrays(self):
        output = self.compile('let text = String::from("alive"); '
                              'let args = [PicArg::from(text.as_str())]; '
                              'let slice: &[PicArg<\'_>] = &args; '
                              '_print_fmt("{}", slice); '
                              '_println_fmt("{}", &args); '
                              '_println_fmt("empty", &[]);', run=True)
        self.assertEqual(output, "alivealive\nempty\n")


if __name__ == "__main__":
    unittest.main()
