"""Compile the real handoff type and reject unchecked construction and replay."""
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / "tests/checked_return.rs").read_text().replace(
    "../src/syscall/checked_return.rs", str(root / "src/syscall/checked_return.rs"))
cases = {
    "forge": ('fn invalid() { let _ = checked_return::CheckedReturn { '
              'slot: 1, frame: 42, plan: entry_abi::RuntimeEntryPlan(7), result_ptr: 4096, result_len: 4 }; }', "E0451"),
    "replay": ('fn invalid() { let p = checked_return::CheckedReturn::check(1, 4096, 4).unwrap(); '
               'let _ = p.consume(); let _ = p.consume(); }', "E0382"),
    "replace_payload": ('fn invalid() { let mut p = checked_return::CheckedReturn::check(1, 4096, 4).unwrap(); '
                        'p.result_len = 8; }', "E0616"),
}
with tempfile.TemporaryDirectory(dir=root / "target/tmp") as tmp:
    for name, (case, error) in cases.items():
        path = Path(tmp) / (name + ".rs")
        path.write_text(source + "\n" + case + "\n")
        result = subprocess.run(
            ["rustc", "+" + sys.argv[1], "--edition=2024", "--test", str(path),
             "--target", sys.argv[2], "-o", str(Path(tmp) / name)],
            capture_output=True, text=True)
        assert result.returncode != 0 and f"error[{error}]" in result.stderr, result.stderr
        print(f"PASS: {name} rejected with {error}")
