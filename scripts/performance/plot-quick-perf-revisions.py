#!/usr/bin/env python3
"""Render paired complete-build quick-perf evidence as SVG/PNG and a CSV table."""
import argparse
import csv
import json
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np


def render(source, prefix, *, title=None, baseline_label=None, candidate_label=None):
    data=json.loads(source.read_text());assert data['status']=='PASS'
    rows=data['results'];n=len(rows);y=np.arange(n)
    prefix.parent.mkdir(parents=True,exist_ok=True)
    base=data['protocol']['source_summaries']['A']['commit'][:8]
    plt.rcParams.update({'font.family':'DejaVu Sans','font.size':10,'axes.spines.top':False,
                         'axes.spines.right':False,'axes.spines.left':False})
    fig,axs=plt.subplots(1,3,figsize=(18,max(10,n*.48)),gridspec_kw={'width_ratios':[1.55,1,1]},sharey=True)
    fig.patch.set_facecolor('#f8fafc')
    a=[r['warm_tps']['A_median'] for r in rows];b=[r['warm_tps']['B_median'] for r in rows]
    axs[0].barh(y-.17,a,.31,color='#64748b',label=baseline_label or f'master {base}')
    axs[0].barh(y+.17,b,.31,color='#0d9488',label=candidate_label or 'Uncommitted workspace')
    limit=max(a+b)*1.19;axs[0].set_xlim(0,limit)
    for i,(av,bv) in enumerate(zip(a,b)):
        axs[0].text(av+limit*.012,i-.17,f'{av:.1f}',va='center',fontsize=8,color='#475569')
        axs[0].text(bv+limit*.012,i+.17,f'{bv:.1f}',va='center',fontsize=8,color='#0f766e')
    axs[0].set_yticks(y,[r['label'] for r in rows]);axs[0].invert_yaxis()
    axs[0].set_title('Warm throughput — successful tx/s',loc='left',fontweight='bold',pad=18)
    axs[0].set_xlabel('Higher is faster');axs[0].legend(loc='upper left',bbox_to_anchor=(0,1.025),ncol=2,fontsize=8,frameon=False)
    for ax,metric,panel_title in zip(axs[1:],['warm_ms','cold_ms'],['Warm service-time change','Cold service-time change']):
        ax.axvline(0,color='#94a3b8',lw=1)
        for i,r in enumerate(rows):
            m=r[metric];v=m['paired_percent'];lo,hi=m['ci95_percent']
            color='#0d9488' if hi<0 else '#dc2626' if lo>0 else '#64748b'
            ax.plot([lo,hi],[i,i],color=color,lw=2,alpha=.8)
            ax.scatter([v],[i],color=color,s=23,zorder=3)
        ax.set_title(panel_title,loc='left',fontweight='bold',pad=18)
        extent=max(abs(v) for r in rows for v in r[metric]['ci95_percent'])
        if extent>12:
            # Preserve wide intervals without hiding the small paired effects.
            ax.set_xscale('symlog',linthresh=4)
            low,high=ax.get_xlim()
            ticks=[v for v in (-100,-40,-10,-4,-2,0,2,4,10,40,100) if low<=v<=high]
            ax.set_xticks(ticks,[str(v) for v in ticks])
            ax.set_xlabel('Change % (linear ±4%; log outside)\nNegative is faster')
        else:
            ax.set_xlabel('Paired change %; negative is faster')
    for ax in axs:
        ax.set_facecolor('#f8fafc');ax.grid(axis='x',color='#e2e8f0',lw=.6);ax.set_axisbelow(True)
        for i in range(n):
            if i%2==0:ax.axhspan(i-.48,i+.48,color='#e2e8f0',alpha=.25,zorder=0)
        ax.tick_params(axis='y',length=0)
    fig.suptitle(title or 'SOFTWARE MMU | master vs uncommitted workspace',x=.035,ha='left',fontsize=21,fontweight='bold',color='#0f172a')
    fig.text(.035,.025,f"CPU {data['protocol']['cpu']} | {data['protocol']['blocks']} paired AB/BA blocks | 1 cold + 2 warmup + 5 steady calls per fresh process\n"
             'Medians across blocks; pointwise bootstrap 95% intervals. Grey: interval crosses zero. Engineering survey, not formal G3 or tail latency.',fontsize=10,color='#475569')
    fig.tight_layout(rect=[.015,.065,.99,.95],w_pad=3)
    fig.savefig(str(prefix)+'.svg');fig.savefig(str(prefix)+'.png',dpi=160);plt.close(fig)
    with Path(str(prefix)+'.csv').open('w') as f:
        fields=['case','label','baseline_warm_tps','candidate_warm_tps','baseline_warm_ms','candidate_warm_ms','warm_change_percent','warm_ci_low','warm_ci_high','baseline_cold_ms','candidate_cold_ms','cold_change_percent','cold_ci_low','cold_ci_high','baseline_instructions','candidate_instructions','baseline_label','candidate_label']
        writer=csv.DictWriter(f,fieldnames=fields);writer.writeheader()
        for r in rows:
            warm=r['warm_ms'];cold=r['cold_ms'];ins=r['warm_instructions'];tps=r['warm_tps']
            writer.writerow(dict(zip(fields,[r['case'],r['label'],tps['A_median'],tps['B_median'],warm['A_median'],warm['B_median'],warm['paired_percent'],*warm['ci95_percent'],cold['A_median'],cold['B_median'],cold['paired_percent'],*cold['ci95_percent'],ins['A_median'],ins['B_median'],baseline_label or data['protocol']['A'],candidate_label or data['protocol']['B']])))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('summary',type=Path);p.add_argument('output_prefix',type=Path)
    p.add_argument('--title');p.add_argument('--baseline-label');p.add_argument('--candidate-label')
    a=p.parse_args();render(a.summary,a.output_prefix,title=a.title,baseline_label=a.baseline_label,candidate_label=a.candidate_label)
