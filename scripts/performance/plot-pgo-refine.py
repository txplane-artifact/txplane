#!/usr/bin/env python3
"""Plot independently verified old/weighted/native PGO results without rerunning."""
import argparse
import json
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory',type=Path)
    args=parser.parse_args();root=args.directory.resolve()
    assert json.loads((root/'status.json').read_text())['status']=='PASS'
    results=json.loads((root/'comparison.json').read_text())
    fig,axes=plt.subplots(1,len(results),figsize=(18,16),sharey=True,squeeze=False)
    for ax,(backend,result) in zip(axes[0],results.items()):
        assert result['status']=='PASS' and len(result['cases'])==26
        cases=result['cases'];y=list(range(26))
        old={r['case']:r['change_percent'] for r in result['rows'] if r['label']=='old-pgo'}
        for offset,key,color,label in [(-.25,'old','#94a3b8','Old PGO, paired retest'),
                (0,'pure_pgo_change_percent','#d97706','Improved PGO, generic CPU'),
                (.25,'optimized_change_percent','#2563eb','Native + selected PGO')]:
            values=[old[r['case']] if key=='old' else r[key] for r in cases]
            ax.barh([v+offset for v in y],values,height=.23,color=color,label=label)
        ax.set_yticks(y,[r['case'] for r in cases],fontsize=9)
        ax.set_title(backend,fontsize=14)
        ax.set_xlabel('Hot TPS change vs reference (%)')
        ax.axvline(0,color='#475569',linewidth=.8)
        ax.grid(axis='x',alpha=.2);ax.set_axisbelow(True);ax.legend(fontsize=9,loc='best')
    axes[0,0].invert_yaxis()
    fig.suptitle('26 cases: paired retest, profile refinement, and CPU-specific optimization',fontsize=16)
    fig.text(.5,.012,'Same eight-call sequence; six paired blocks; calls 4-8 scored. Blue combines native CPU code generation and PGO.\n'
             'No CPU prelude in final results. Serial engineering survey; point estimates, not concurrent capacity or p95/p99.',ha='center',fontsize=10)
    fig.tight_layout(rect=(0,.04,1,.97))
    for ext in ('png','svg'):fig.savefig(root/('pgo-refinement.'+ext),dpi=160,bbox_inches='tight')
    plt.close(fig)


if __name__=='__main__':main()
