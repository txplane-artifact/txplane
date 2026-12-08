#!/usr/bin/env bash
# Current candidate ABI: ten complete Coin services; provider selected at build/install.
set -euo pipefail
case "${1:-}" in
  ""|--skip-build) ;;
  -h|--help) echo 'usage: bash scripts/regression/regression-basic-coin.sh [--skip-build]'; exit 0 ;;
  *) echo 'unknown argument' >&2; exit 2 ;;
esac
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
export CARGO_NET_OFFLINE=true
LOG_DIR="${COIN_RESULTS:-$ROOT/target/basic-coin-regression/$(date -u +%Y%m%dT%H%M%SZ)-$$}"
mkdir -p "$LOG_DIR"
run() {
  local label="$1"; shift
  if ! "$@" >"$LOG_DIR/$label.log" 2>&1; then
    tail -n 50 "$LOG_DIR/$label.log"
    return 1
  fi
  printf 'PASS %s\n' "$label"
}
if [[ "${1:-}" != --skip-build ]]; then
  run kernel make -C kernel all check-layout
  run bpa make -C contract-examples/txplane_coin_acceptance MODULES=modules/basic_probe all verify-bpa
fi
if [[ "${COIN_SKIP_UNIT:-0}" != 1 ]]; then
  run retired-state python3 -B "$ROOT/scripts/txplane-build.py" run cargo test --offline --locked -p txplane-chain --lib coin_migration -- --quiet
  run abi python3 -B "$ROOT/scripts/txplane-build.py" run cargo test --offline --locked -p txplane_abi --lib -- --quiet
  run semantics python3 -B "$ROOT/scripts/txplane-build.py" run cargo test --offline --locked -p txplane-coin -- --quiet
fi
BASE=(bash scripts/regression/regression.sh --profile debug --contract contract-examples/txplane_coin_acceptance
  --module basic_probe --caller 0 --limit 50000000 --kernel kernel/kernel.elf
  --skip-kernel-build --skip-contract-build --basic-coin)
# Reuse the exact frozen G4 artifacts without invoking Cargo during measurement admission.
if [[ -n "${COIN_DRIVER:-}" ]]; then
  BASE=("$COIN_DRIVER" --bpa "${COIN_BPA:?COIN_BPA required with COIN_DRIVER}"
    --module basic_probe --caller 0 --limit 50000000 --kernel "${COIN_KERNEL:?COIN_KERNEL required with COIN_DRIVER}" --basic-coin)
fi
COIN_PATH="${COIN_PATH:-$("${TXPLANE_CONFIG_PYTHON:-python3}" -B "$ROOT/scripts/configure.py" value --field kernel.function_location)}"
if [[ "$COIN_PATH" == kernel-module ]]; then
  BASE+=(--coin-function-module "${COIN_FUNCTION_MODULE:-$ROOT/sdk-and-tools/crates/system-bpa/coin-service/target/coin-function.txar}")
fi
run basic_coin_probe "${BASE[@]}" --function basic_coin_probe
run persisted_probe "${BASE[@]}" --function persisted_probe --repeat 3
for entry in raw_write_probe insufficient_probe overflow_probe destroy_nonzero_probe generic_create_probe forged_cap_probe output_alias_probe generic_delete_probe generic_transfer_probe raw_supply_write_probe stale_view_probe; do
  run "$entry" "${BASE[@]}" --function "$entry" --expect-rejected
done
python3 - "$LOG_DIR" <<'PY'
from pathlib import Path
import re, sys
root=Path(sys.argv[1])
expected={
    'raw_write_probe':('UserTrap',None),
    'raw_supply_write_probe':('UserTrap',None),
    'stale_view_probe':('UserTrap',None),
    'generic_create_probe':('UserTrap',0xffffffff),
    'generic_delete_probe':('UserTrap',0xffffffff),
    'generic_transfer_probe':('UserTrap',0xffffffff),
    'output_alias_probe':('UserTrap',None),
    'insufficient_probe':('SemanticError',0x434f1002),
    'overflow_probe':('SemanticError',0x434f1004),
    'destroy_nonzero_probe':('SemanticError',0x434f1002),
    'forged_cap_probe':('SemanticError',0x434f1002),
}
for entry,(kind,code) in expected.items():
    text=(root/f'{entry}.log').read_text()
    rows=[line for line in text.splitlines() if line.startswith('invoke: status=')]
    assert rows,entry+' did not execute'
    row=rows[-1]
    assert f'failure_kind={kind}' in row,(entry,row)
    if code is not None:
        match=re.search(r'failure_code=(\d+)',row)
        assert match and int(match[1])==code,(entry,row)
    assert 'invoke: rollback=PASS' in text,(entry,'missing durable rollback evidence')
text=(root/'basic_coin_probe.log').read_text()
assert 'TX basic Coin lifecycle PASS' in text
assert 'invoke: status=Committed' in text
records=re.findall(r'^invoke: coin_record=\d+ object_type_id=(\d+) amount=(\d+) owner=(.+)$',text,re.M)
assert sorted((int(kind),int(amount),owner) for kind,amount,owner in records)==[
    (0x434f0001,50,'address:0x'+'00'*32),
    (0x434f0002,50,'contract:100'),
],records
created=re.findall(r'^invoke: created_object=\d+ owner=.+ object_type_id=(\d+) version=\d+$',text,re.M)
assert sorted(map(int,created))==[0x434f0001,0x434f0002,0x434f0003,0x434f0008],created
print('Basic Coin: committed ledger amounts, owners and net lifecycle verified')
replay=(root/'persisted_probe.log').read_text()
for label,supply in [('invoke',50),('invoke_repeat_2',100),('invoke_repeat_3',150)]:
    assert f'{label}: status=Committed' in replay
    values=re.findall(r'^'+label+r': coin_record=\d+ object_type_id=(\d+) amount=(\d+) owner=(.+)$',replay,re.M)
    assert sorted((int(k),int(v),o) for k,v,o in values)==[
        (0x434f0001,50,'address:0x'+'00'*32),(0x434f0002,supply,'contract:100')
    ],(label,values)
assert replay.count('TX persisted Coin lifecycle PASS')==2
print('Basic Coin: persisted cap reload and supply across three commits verified')
print('Basic Coin: actual rejection kinds and business rollback verified')
PY
printf 'BASIC_COIN status=PASS functional_cases=13 performance=NOT_RUN results=%s\n' "$LOG_DIR"
