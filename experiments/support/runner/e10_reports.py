"""Tables and standalone figures from independently verified E10 block results."""
import csv
from pathlib import Path


def export(out,protocol,result,*,paper_dir=None):
    profile=protocol['profile'] + (' / performance + isolation' if 'host_policy' in protocol else '')
    out=Path(out);spec={c['id']:c for c in protocol['cells']};rows=[]
    for observed in result['cells']:
        cell=spec[observed['cell']];estimate=observed['tps'];ci=estimate['ci95'] or [None,None]
        rows.append(dict(cell=cell['id'],workload=cell['workload'],backend=cell['backend'],model=cell['model'],
            kind=cell['kind'],cores=cell['cores'],conflict_rate=cell['conflict_rate'],tps=estimate['estimate'],
            ci95_low=ci[0],ci95_high=ci[1],blocks=estimate['independent_pairs']))
    comparisons=[]
    for row in result['comparisons']:
        value=row['ratio'];ci=value['ci95'] or [None,None]
        comparisons.append(dict(cell=row['cell'],reference=row['reference'],speedup=value['estimate'],
            percentage_change=(value['estimate']-1)*100,ci95_low=ci[0],ci95_high=ci[1]))
    for name,values in [('cells',rows),('comparisons',comparisons)]:
        with (out/(name+'.csv')).open('w',newline='') as stream:
            writer=csv.DictWriter(stream,fieldnames=list(values[0]));writer.writeheader();writer.writerows(values)
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    plt.rcParams.update({'font.family':'DejaVu Sans','svg.hashsalt':'txplane-e10-fixed-model-v1'})
    for workload in ('minimal','object-update'):
        figure,axis=plt.subplots(figsize=(6,4),layout='constrained')
        for backend in ('software-mmu','host-mmu'):
            selected=sorted((r for r in rows if r['kind']=='scaling' and r['workload']==workload and r['backend']==backend),key=lambda r:r['cores'])
            errors=None if selected[0]['ci95_low'] is None else [[r['tps']-r['ci95_low'] for r in selected],[r['ci95_high']-r['tps'] for r in selected]]
            axis.errorbar([r['cores'] for r in selected],[r['tps'] for r in selected],yerr=errors,marker='o',label=backend+' / '+selected[0]['model'])
        axis.set(xlabel='Physical cores (whole process pool)',ylabel='Successful batch transactions / second',
                 title=workload+' / '+profile+' / PGO on');axis.legend();axis.grid(alpha=.2)
        figure.savefig(out/('scaling-'+workload+'.svg'),metadata={'Date':None,'Creator':'TxPlane E10 report'})
        figure.savefig(out/('scaling-'+workload+'.png'),dpi=160,metadata={'Creator':'TxPlane E10 report'});plt.close(figure)
    diagnostic = next(c['cores'] for c in spec.values() if c['kind'] == 'contention')
    figure,axis=plt.subplots(figsize=(6,4),layout='constrained')
    for backend in ('software-mmu','host-mmu'):
        selected=sorted((r for r in rows if r['backend']==backend and r['workload']=='object-update' and
            (r['kind']=='contention' or r['kind']=='scaling' and r['cores']==diagnostic)),key=lambda r:r['conflict_rate'])
        errors=None if selected[0]['ci95_low'] is None else [[r['tps']-r['ci95_low'] for r in selected],[r['ci95_high']-r['tps'] for r in selected]]
        axis.errorbar([r['conflict_rate'] for r in selected],[r['tps'] for r in selected],yerr=errors,marker='o',label=backend+' / '+selected[0]['model'])
    axis.set(xlabel='Requested shared hot-set fraction',ylabel='Successful batch transactions / second',title=f'Object update, {diagnostic} cores / '+profile+' / PGO on')
    axis.legend();axis.grid(alpha=.2)
    figure.savefig(out/'contention.svg',metadata={'Date':None,'Creator':'TxPlane E10 report'})
    figure.savefig(out/'contention.png',dpi=160,metadata={'Creator':'TxPlane E10 report'});plt.close(figure)
    if paper_dir is not None:
        import sys as _sys
        plot_support = Path(__file__).resolve().parents[1] / 'plot'
        if str(plot_support) not in _sys.path:
            _sys.path.insert(0, str(plot_support))
        from experiment_hooks import export_e10_paper
        export_e10_paper(out, paper_dir=Path(paper_dir))
