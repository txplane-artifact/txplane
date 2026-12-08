#!/usr/bin/env bash
# One integrated A/C/B functional matrix after all providers have been connected.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
RESULTS="${COIN_MATRIX_RESULTS:-$ROOT/target/coin-matrix/$(date -u +%Y%m%dT%H%M%SZ)-$$}"
mkdir -p "$RESULTS"
export CARGO_NET_OFFLINE=true
make -C sdk-and-tools/crates/system-bpa/coin-service all >"$RESULTS/module-build.log" 2>&1
make -C contract-examples/txplane_coin_acceptance MODULES=modules/basic_probe all verify-bpa >"$RESULTS/user-build.log" 2>&1
# Host is an ablation control only. Leave the single formal kernel on builtin.
for route in host-reference kernel-module kernel-builtin; do
  make -C kernel FUNCTION_LOCATION="$route" all check-layout >"$RESULTS/$route-build.log" 2>&1
  COIN_PATH="$route" COIN_SKIP_UNIT=1 COIN_RESULTS="$RESULTS/$route" \
    bash scripts/regression/regression-basic-coin.sh --skip-build | tee "$RESULTS/$route-summary.log"
done
python3 - "$RESULTS" <<'PY'
import json,re,sys
from pathlib import Path
root=Path(sys.argv[1]);snapshots={}
for route in ['kernel-builtin','kernel-module','host-reference']:
    rows={}
    for log in sorted((root/route).glob('*.log')):
        text=log.read_text()
        # Compare semantic effects and durable outcomes; instruction/gas/transport
        # usage and Profile identity intentionally vary with the selected provider.
        receipts=re.findall(r'^(invoke(?:_repeat_\d+)?): status=(\w+).*? failure_kind=(\S+) failure_code=(\S+)',text,re.M)
        ledger=re.findall(r'^(invoke(?:_repeat_\d+)?): coin_record=\d+ (.+)$',text,re.M)
        created=re.findall(r'^invoke: created_object=\d+ (.+)$',text,re.M)
        events=re.findall(r'^invoke: event_material=\d+ (.+)$',text,re.M)
        assert receipts,(route,log,'no execution receipt')
        rows[log.stem]={'receipts':receipts,'ledger':sorted(ledger),'created':sorted(created),'events':events,'rollback':'invoke: rollback=PASS' in text}
    assert len(rows)==13,(route,len(rows))
    snapshots[route]=rows
reference=snapshots['host-reference']
for route,rows in snapshots.items():
    assert rows==reference,(route,'semantic result mismatch; inspect source logs')
(root/'consistency.json').write_text(json.dumps({'status':'PASS','cases_per_route':13,'providers':snapshots},indent=2)+'\n')
print('COIN_MATRIX status=PASS routes=3 cases_per_route=13 consistency=PASS performance=NOT_RUN results='+str(root))
PY
