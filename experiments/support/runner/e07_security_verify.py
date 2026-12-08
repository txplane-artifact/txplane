"""Select the saved evidence schema without reinterpreting historical pilot raw."""
import json,sys
from pathlib import Path

def main(directory):
    directory=Path(directory).resolve();raw=directory/'raw'
    if (raw/'plan.json').exists():
        from e07_security_v2 import verify
        plan=json.loads((raw/'plan.json').read_text());build=Path(plan['build'])
        if plan['stage']!='paper':raise ValueError('paper raw requires the full paper matrix')
        verify(build,directory/'acceptance');result=verify(build,raw)
    else:
        from e07_security_oracle import verify
        result=verify(raw)
    print(result['status']);return int(result['status']!='PASS')
if __name__=='__main__':sys.exit(main(sys.argv[1]))
