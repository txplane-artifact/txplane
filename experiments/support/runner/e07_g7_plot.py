"""Rebuild G7's fixed two-panel SVG from independently verified raw evidence."""
import argparse
import csv
import importlib.metadata
import json
import math
import os
from pathlib import Path
import statistics

from e05_experiment import read, require, write
from e07_g7_build import sha
from e07_g7_experiment import verify
from e07_g7_semantics import verify as verify_semantics

COLORS = dict(T='#2166ac',F='#d95f02',P='#1b9e77',H='#7570b3')


def tsv(path, rows):
    require(rows,'G7 empty export')
    with Path(path).open('x',newline='') as stream:
        writer = csv.DictWriter(stream,fieldnames=list(rows[0]),delimiter='\t')
        writer.writeheader();writer.writerows(rows)


def depth_rows(directory, semantic_directory, chart):
    verified = verify_semantics(semantic_directory)
    require(sha(Path(directory)/'build/manifest.json')==sha(Path(semantic_directory)/'build/manifest.json'),
            'G7 depth resource evidence uses a different compiled inventory')
    distributions = {(r['scene'],r['mode']):r for r in chart['distributions']}
    rows = []
    for depth in (2,4):
        for mode in COLORS:
            identity = f'organization-depth-{depth}-{mode}-trace'
            require(any(r['job']['id']==identity for r in verified['checks']),'G7 missing depth trace')
            raw = read(Path(semantic_directory)/'raw'/identity/'result.json')
            for role in ('cold','measure'):
                transaction = next(r for r in raw['transactions'] if r['role']==role)
                resource = transaction['execution_resources'];counts = resource['counts'];peak = resource['peak']
                latency = distributions[(f'depth-{depth}',mode)]
                rows.append(dict(depth=depth,mode=mode,role=role,
                    off_latency_ns=(statistics.median(latency['cold_ns']) if latency['cold_ns'] else None)
                        if role=='cold' else latency['block_median_ns'],
                    kernel_constructs=counts.get('kernel.construct',0),user_vm_constructs=counts.get('user.construct',0),
                    context_constructs=counts.get('context.construct',0),user_activations=counts.get('frame.activate',0),
                    peak_kernel_vms=peak.get('kernel',0),peak_user_vms=peak.get('user',0),
                    peak_active_frames=peak.get('active_frames',0),peak_active_contexts=peak.get('active_contexts',0),
                    live_idle_user_vms=sum(v[0]=='user' for v in resource['live_resources'].values()),
                    selected_user_private_mapping_pages=peak.get('selected_private_pages'),
                    kernel_private_pages=None,total_unique_private_pages=None,
                    virtual_reserved_bytes=None,per_resource_heap_bytes=None,
                    diagnostic_process_peak_rss_kib=raw['process_memory']['peak_rss_kib'],
                    memory_scope='selected mapping peak is one USER View; RSS is entire diagnostic process; blank is unavailable'))
    return rows


def draw_execution_organization(summary, chart, output):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt

    plt.rcParams.update({'svg.fonttype':'none','svg.hashsalt':'txplane-e07-g7-v1','font.size':10,
                         'axes.spines.top':False,'axes.spines.right':False})
    distributions = {(r['scene'],r['mode']):r for r in chart['distributions']}
    comparisons = {(r['scene'],r['comparison']):r for r in chart['comparisons']}
    figure,axes = plt.subplots(1,2,figsize=(12,4.5))
    def series(axis,x,estimates,**style):
        y = [e['estimate']/1e6 if e is not None else math.nan for e in estimates]
        axis.plot(x,y,marker='o',markersize=4,**style)
        for position,estimate in zip(x,estimates):
            if estimate is not None and estimate['ci95'] is not None:
                lo,hi = estimate['ci95'];center = estimate['estimate']
                axis.errorbar([position],[center/1e6],
                    yerr=[[(center-lo)/1e6],[(hi-center)/1e6]],fmt='none',
                    color=style['color'],capsize=3,linewidth=1)
    for mode,color in COLORS.items():
        series(axes[0],[1,8,64],[distributions[(f'scale-{n}',mode)]['block_estimate']
            for n in (1,8,64)],color=color,label=mode)
    axes[0].set(title='a  Call scale',xlabel='Non-root calls N',ylabel='Whole transaction latency (ms)',xticks=[1,8,64])
    axes[0].legend(title='Execution path',ncol=4,frameon=False)
    for mode in ('F','P','H'):
        for permission,linestyle in [('ro','-'),('rw','--')]:
            names = ['scale-8' if (permission,size)==('ro',4096) else f'object-{permission}-{size}'
                     for size in (256,4096,65536)]
            series(axes[1],[256,4096,65536],
                [comparisons[(name,'T-'+mode)]['reference_minus_T_ns'] for name in names],
                color=COLORS[mode],linestyle=linestyle,label=mode+' / '+permission.upper())
    axes[1].axhline(0,color='#555555',linewidth=.8)
    axes[1].set_xscale('log',base=2)
    axes[1].set(title='b  Object scale (N=8)',xlabel='Effective object length S',
                ylabel='Reference minus T (ms)',xticks=[256,4096,65536],xticklabels=['256 B','4 KiB','64 KiB'])
    axes[1].legend(ncol=3,frameon=False)
    for axis in axes:
        axis.grid(axis='y',alpha=.2);axis.set_axisbelow(True)
    label = ('FORMAL 12-BLOCK SAMPLE — see archive acceptance' if summary['performance_accepted']
             else 'DEVELOPMENT — NOT PAPER QUALIFIED')
    figure.suptitle('G7 execution organization | '+label,fontsize=12)
    caption='Median of steady block medians; CI uses paired blocks. Positive difference favors T. Missing points remain missing.'
    if summary.get('calibration_disclosure'):
        caption+='\nCompiler gate shifts are disclosed in qualification.json; timings are uncorrected. Fixed RV32 artifacts only.'
    if summary.get('measurement_disclosure'):
        caption+='\nFixed-artifact total latency; calibration partly unexplained. Public upgrade costs and limitations: qualification.json.'
    figure.text(.5,.015,caption,ha='center',fontsize=8)
    figure.tight_layout(rect=(0,.055,1,.94))
    figure.savefig(output/'g7-execution-organization.svg',metadata={'Date':None})
    plt.close(figure)


def render(directory, output, *, semantic_directory=None):
    directory,output = Path(directory).resolve(),Path(output).resolve()
    summary,chart = verify(directory)
    require(not output.exists(),'G7 plot output already exists')
    output.mkdir(parents=True)
    os.environ.setdefault('MPLCONFIGDIR',str(output/'matplotlib-cache'))
    draw_execution_organization(summary, chart, output)
    write(output/'chart-data.json',chart);write(output/'qualification.json',summary)
    tsv(output/'latency.tsv',[dict(scene=r['scene'],mode=r['mode'],successful=r['successful'],
        attempted=r['attempted'],steady_block_median_ns=r['block_median_ns'],p95_ns=r['p95_ns'],
        successful_tx_per_second=r['successful_tx_per_second']) for r in chart['distributions']])
    tsv(output/'paired-differences.tsv',[dict(scene=r['scene'],comparison=r['comparison'],
        reference_minus_T_ns=r['reference_minus_T_ns']['estimate'] if r['reference_minus_T_ns'] else None,
        ci95_low_ns=(r['reference_minus_T_ns']['ci95'] or [None,None])[0] if r['reference_minus_T_ns'] else None,
        ci95_high_ns=(r['reference_minus_T_ns']['ci95'] or [None,None])[1] if r['reference_minus_T_ns'] else None,
        pairs=len(r['pairs']),qualification=r['qualification']) for r in chart['comparisons']])
    if semantic_directory is not None:
        tsv(output/'depth-memory.tsv',depth_rows(directory,semantic_directory,chart))
    packages = {n:importlib.metadata.version(n) for n in (
        'matplotlib','numpy','contourpy','cycler','fonttools','kiwisolver','packaging',
        'pillow','pyparsing','python-dateutil','six')}
    (output/'plot-requirements.lock.txt').write_text(''.join(n+'=='+v+'\n' for n,v in sorted(packages.items())))
    write(output/'lineage.json',dict(run=str(directory),prepare_sha256=sha(directory/'prepare.json'),
        semantic_run=str(semantic_directory) if semantic_directory else None,
        semantic_prepare_sha256=sha(Path(semantic_directory)/'prepare.json') if semantic_directory else None,
        matplotlib_version=packages['matplotlib'],packages=packages,renderer_sha256=sha(Path(__file__)),
        files={p.name:sha(p) for p in output.iterdir() if p.is_file()}))
    import sys as _sys
    plot_support = Path(__file__).resolve().parents[1] / 'plot'
    if str(plot_support) not in _sys.path:
        _sys.path.insert(0, str(plot_support))
    from experiment_hooks import export_g7_paper
    export_g7_paper(output)
    return summary


if __name__=='__main__':
    parser = argparse.ArgumentParser();parser.add_argument('directory',type=Path)
    parser.add_argument('output',type=Path);parser.add_argument('--semantic-directory',type=Path)
    args = parser.parse_args()
    print(json.dumps(render(args.directory,args.output,semantic_directory=args.semantic_directory),indent=2))
