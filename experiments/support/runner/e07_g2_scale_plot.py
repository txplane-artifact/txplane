"""Figures for the complete light G2 workload; reject old/partial workload bundles."""
import csv
import hashlib
import json
from pathlib import Path
import random
import statistics

from e07_g2_statistics import scale_contrasts
from e07_g2_object_scale import SCALE_WORKLOAD

COLORS={'copy':'#D55E00','cow':'#CC79A7','handoff':'#009E73','share':'#009E73'}
LABELS={'copy':'Copy','cow':'CoW','handoff':'Zero-copy handoff','share':'Read-only sharing'}
RW=('copy','cow','handoff')
RW_PAIRS=(('copy','handoff'),('cow','handoff'),('copy','cow'))
PAIR_STYLES={('copy','handoff'):('#D55E00','s'),('cow','handoff'):('#0072B2','o'),
             ('copy','cow'):('#9D5087','^'),('copy','share'):('#008566','D')}


def read(path):return json.loads(path.read_text())
def rows(path):
    with path.open() as f:return list(csv.DictReader(f))
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()


def sample_identity(batch, specs):
    """Use the sampled fixture manifest and linked ELF hashes when replotting an older batch."""
    spec = next(iter(specs.values()))
    identity = {
        'bpa': spec['fixture']['bpa']['sha256'],
        'kernel': spec['fixture']['kernel']['sha256'],
        'hosts': {
            name: {mode: binary['sha256'] for mode, binary in group['binaries'].items()}
            for name, group in specs.items()
        },
    }
    record = spec['fixture_manifest']
    for manifest in (batch.parent/'fixture'/'manifest.json', Path(record['path'])):
        source = manifest.parent/'source'/'source.json'
        if manifest.is_file() and source.is_file() and sha(manifest)==record['sha256']:
            if sha(source)!=read(manifest)['source_sha256']:
                raise ValueError('sampled fixture source manifest changed')
            frozen = read(source)
            identity.update(fixture_commit=frozen['base_commit'], fixture_dirty=frozen['dirty'])
            break
    return identity


def sample_description(identity):
    return f"BPA `{identity['bpa'][:12]}`, Kernel `{identity['kernel'][:12]}`. Host ELF identities are recorded in manifest.json."


def block_times(block_rows, fields):
    times = {}
    for row in block_rows:
        point = tuple(int(row[f]) for f in fields)
        by_block = times.setdefault((point,row['variant']),{})
        block = int(row['block'])
        if block in by_block:
            raise ValueError('duplicate independent block')
        by_block[block] = float(row['service_ms'])
    return times


def plot_paired(ax, points, labels, times, contrasts, pairs):
    """Plot individual paired block savings, the registered median and available paper intervals."""
    ax.axhline(0, color='#64748b', linewidth=.85)
    for i,(base,target) in enumerate(pairs):
        xs, meds = [], []
        color, marker = PAIR_STYLES[base,target]
        for j,point in enumerate(points):
            row = contrasts[point,base,target]
            ref, measured = times[point,base], times[point,target]
            if ref.keys()!=measured.keys() or len(ref)!=row['blocks']:
                raise ValueError('unmatched timing blocks')
            effects = [100*(1-measured[b]/ref[b]) for b in sorted(ref)]
            if abs(statistics.median(effects)-row['saving_pct'])>1e-8:
                raise ValueError('plotted effect differs from registered paired statistics')
            x = j + (i-(len(pairs)-1)/2)*.16
            xs.append(x)
            meds.append(row['saving_pct'])
            dots = [x+.072*(k/max(1,len(effects)-1)-.5) for k in range(len(effects))]
            ax.scatter(dots,effects,s=12,color=color,alpha=.42,linewidths=0,zorder=2)
            if 'ci_low_pct' in row:
                ax.vlines(x,row['ci_low_pct'],row['ci_high_pct'],color=color,lw=2.1,zorder=3)
        ax.plot(xs,meds,marker=marker,markersize=4.8,color=color,lw=1.5,
                label=f'{LABELS[target]} vs {LABELS[base]}',zorder=4)
    ax.set_xticks(range(len(labels)), labels)
    ax.margins(x=.12)
    ax.set_ylabel('Warm time saved (%)')
    ax.grid(axis='y',alpha=.19)
    ax.legend(frameon=False,fontsize=8)


def render(batch,out):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    from matplotlib.ticker import ScalarFormatter
    bundle=read(batch/'bundle.json')
    assert bundle['schema']=='txplane.g2.scale-light-bundle.v2' and bundle['workload']==SCALE_WORKLOAD
    names=('rw-off','ro-off','rw-count','ro-count')
    summaries={name:read(batch/name/'summary.json') for name in names}
    specs={name:read(batch/name/'spec.json') for name in names}
    assert all(s['status']=='PASS' for s in summaries.values())
    assert all(s['workload']==SCALE_WORKLOAD for s in specs.values())
    assert len({s['fixture']['bpa']['sha256'] for s in specs.values()})==1
    assert len({(s['cpu'],s['fixture']['kernel']['sha256']) for s in specs.values()})==1
    assert (len(summaries['rw-off']['curves']),len(summaries['ro-off']['curves']))==(33,10)
    profile=bundle['profile'];blocks={name:rows(batch/name/'blocks.csv') for name in names}
    out.mkdir(parents=True,exist_ok=False);figs=out/'figures';figs.mkdir()
    comparisons = scale_contrasts(batch,profile,for_plot=True)
    for name in ('rw-off','ro-off'):
        for curve in summaries[name]['curves']:
            values=[float(b['service_ms']) for b in blocks[name] if
                    all(b[k]==str(curve[k]) for k in ('variant','size','calls','write_bytes'))]
            if profile=='paper':
                rng=random.Random(0)
                boot=sorted(statistics.median([values[rng.randrange(len(values))] for _ in values]) for _ in range(10000))
                curve.update(ci_low_ms=boot[250],ci_high_ms=boot[9749])
    plt.rcParams.update({'font.family':'DejaVu Sans','font.size':9,'axes.spines.top':False,
        'axes.spines.right':False,'pdf.fonttype':42,'svg.fonttype':'none','savefig.dpi':180})
    files=[]
    note=('Quick: 3 independent blocks x 3 measurements; no CI or tail claim.' if profile=='quick'
          else 'Fixed 12 blocks x 10 measurements; paired block intervals in paired.json.')
    def save(fig,name):
        caption = note
        if name in ('light-size-calls', 'publication-size-panel'):
            caption += ' Positive = target faster. Dots show blocks, lines show paired medians.'
        fig.tight_layout(rect=(0,.09,1,.93))
        fig.text(.02,.025,caption,fontsize=7)
        for ext in ('png','pdf','svg'):
            path=figs/(name+'.'+ext);fig.savefig(path);files.append(path)
        plt.close(fig)
    dimensions = ('size','calls','write_bytes')
    timings = {semantic:block_times(blocks[semantic+'-off'],dimensions) for semantic in ('rw','ro')}
    lookup = {semantic:{(tuple(r[k] for k in dimensions),r['baseline'],r['target']):r
                        for r in comparisons if r['semantic']==semantic} for semantic in ('rw','ro')}
    def panel(ax, semantic, calls_axis=False):
        sizes = [4096,16384,65536,262144,1048576]
        calls = [1,2,4,8,16]
        points = ([(65536,n,65536) for n in calls] if calls_axis else
                  [(size,8,size if semantic=='rw' else 0) for size in sizes])
        labels = calls if calls_axis else [size//1024 for size in sizes]
        plot_paired(ax,points,labels,timings[semantic],lookup[semantic],
                    RW_PAIRS if semantic=='rw' else (('copy','share'),))
        ax.set_xlabel('Calls per transaction (64 KiB object)' if calls_axis else 'Object size (KiB), eight calls')
        ax.set_title('64 KiB read + written per call' if calls_axis else
                     'Read-only: full object per call' if semantic=='ro' else 'Read + write: full object per call')
    fig,axes=plt.subplots(1,3,figsize=(13.6,4.6))
    fig.suptitle('Full-object stress test  |  Paired end-to-end effects')
    panel(axes[0],'ro');panel(axes[1],'rw');panel(axes[2],'rw',True)
    save(fig,'light-size-calls')
    fig,axes=plt.subplots(1,2,figsize=(9.6,4.1))
    fig.suptitle('Full-object access  |  Paired warm service time')
    panel(axes[0],'ro');panel(axes[1],'rw')
    save(fig,'publication-size-panel')
    fig,axes=plt.subplots(1,3,figsize=(13,4.4));fig.suptitle('G2 / Write coverage, paired effects and actual copies')
    for i,mode in enumerate(RW):
        data=[next(r for r in summaries['rw-off']['curves'] if r['variant']==mode and r['size']==65536 and r['calls']==8 and r['write_bytes']==amount)
              for amount in (0,16384,65536)]
        errors=None if profile!='paper' else [[r['service_ms']-r['ci_low_ms'] for r in data],[r['ci_high_ms']-r['service_ms'] for r in data]]
        axes[0].bar([j+(i-1)*.24 for j in range(3)],[r['service_ms'] for r in data],yerr=errors,capsize=2,width=.23,color=COLORS[mode],label=LABELS[mode])
    axes[0].set_xticks(range(3),['0%','25%','100%']);axes[0].set_xlabel('64 KiB, 8 calls / fraction written');axes[0].set_ylabel('Warm service (ms)');axes[0].legend(fontsize=7)
    for semantic,mode in (('ro','share'),('rw','cow'),('rw','handoff')):
        data=sorted([p for p in comparisons if p['semantic']==semantic and p['baseline']=='copy' and p['target']==mode and p['calls']==8
                     and p['write_bytes']==(0 if semantic=='ro' else p['size'])],key=lambda r:r['size'])
        errors=None if profile!='paper' else [[p['saving_pct']-p['ci_low_pct'] for p in data],[p['ci_high_pct']-p['saving_pct'] for p in data]]
        axes[1].errorbar([p['size']/1024 for p in data],[p['saving_pct'] for p in data],yerr=errors,capsize=2,
            marker='^' if mode=='cow' else 'o',color='#0072B2' if semantic=='ro' else COLORS[mode],label=LABELS[mode])
    axes[1].axhline(0,color='#999999',lw=.8);axes[1].set_xscale('log',base=2);axes[1].set_xticks([4,16,64,256,1024]);axes[1].xaxis.set_major_formatter(ScalarFormatter())
    axes[1].set_xlabel('Object size (KiB), 8 calls');axes[1].set_ylabel('Warm time saved vs Copy (%)');axes[1].legend(fontsize=7);axes[1].grid(alpha=.2)
    counts=rows(batch/'rw-count/transactions.csv')
    for mode in RW:
        data=sorted([r for r in counts if r['role']=='measure' and r['scenario']=='normal' and r['variant']==mode and r['calls']=='8' and r['size']==r['write_bytes']],key=lambda r:int(r['size']))
        axes[2].plot([int(r['size'])/1024 for r in data],[(int(r['ipc_copy_bytes'])+int(r['source_first_write_bytes']))/1024 for r in data],
                     color=COLORS[mode],marker='o' if mode=='handoff' else '^' if mode=='cow' else 's',label=LABELS[mode])
    axes[2].set_xscale('log',base=2);axes[2].set_yscale('log');axes[2].set_xticks([4,16,64,256,1024]);axes[2].xaxis.set_major_formatter(ScalarFormatter())
    axes[2].set_xlabel('Object size (KiB), 8 full-write calls');axes[2].set_ylabel('IPC + first-write copy (KiB)');axes[2].legend(fontsize=7);axes[2].grid(alpha=.2)
    save(fig,'light-coverage-effects')
    for name,value in [('paired.json',comparisons),('curves.json',summaries)]:
        path=out/name;path.write_text(json.dumps(value,indent=2)+'\n');files.append(path)
    tex=out/'paper_numbers.tex';tex.write_text('% '+SCALE_WORKLOAD+' / '+profile+'\n'+''.join(
        '\\expandafter\\def\\csname GTwo'+name.replace('-','')+'S'+str(r['size'])+'N'+str(r['calls'])+'W'+str(r['write_bytes'])+r['variant']+'Ms\\endcsname{'+f"{r['service_ms']:.3f}"+'}\n'
        for name in ('rw-off','ro-off') for r in summaries[name]['curves']));files.append(tex)
    identity=sample_identity(batch,specs)
    report=out/'REPORT.md'
    lines=['# G2 Lightweight Full Load Quick Results' if profile=='quick' else '# G2 Lightweight Full Load Sampling Results','',
        f'load: `{SCALE_WORKLOAD}`; agreement: `{profile}`.',sample_description(identity),
        'The three-way use of RW supports the same interpreter core as CoW. The two-way use of RO uses a regular core. The following table describes the transport comparisons under the same machine code. The latency of each transport, which is compiled independently, is given separately by native control.',
        'Full read for B, write continuous prefixes at 0% / 25% / 100%; for A, read and use the first character and the last character of the write area after each CALL return. Expected value calculation and full text verification are performed outside of the timing limit.',
        'No word-by-word checksum; return, status, Gas, cost, authorization, rollback, and recovery are compared between transports based on the same load. Independent counting verifies actual reads and writes, and the time consumed in counting is not included in performance data.','',
        '| semantic | Size in KiB | CALL | Written bytes | path | Hot service ms |','| --- | ---: | ---: | ---: | --- | ---: |']
    lines += [f"| {name[:2].upper()} | {r['size']//1024} | {r['calls']} | {r['write_bytes']} | {r['variant']} | {r['service_ms']:.3f} |" for name in ('rw-off','ro-off') for r in summaries[name]['curves']]
    point = (1048576,8,1048576)
    lines += ['', '### 1 MiB object, with continuous full read and full write operations eight times', '',
              'B Reads 8 MiB and writes 8 MiB per operation. The positive value in the table indicates that the target path has shortened the thermal transaction latency of the same paired block.',
              '', '| target | Comparison | Save ms | Save % | The target’s faster number of blocks |','| --- | --- | ---: | ---: | ---: |']
    for baseline,target in RW_PAIRS:
        pair = lookup['rw'][point,baseline,target]
        ref, measured = timings['rw'][point,baseline], timings['rw'][point,target]
        wins = sum(measured[b]<ref[b] for b in ref)
        lines.append(f"| {LABELS[target]} | {LABELS[baseline]} | {pair['saving_ms']:+.3f} | {pair['saving_pct']:+.2f}% | {wins}/{len(ref)} |")
    lines += ['', 'The complete scan group reflects the end-to-end performance when the business volume and object size increase simultaneously. The transport of objects changes with size and the number of calls. See also the same batch of fixed valid read/write volume groups.']
    lines += ['', '![Scale and number of calls](figures/light-size-calls.png)','', '![Coverage and replication](figures/light-coverage-effects.png)','',
        'The quick method only verifies implementation and trends, without making conclusions about p95/p99 or significant superiority. The paper uses a fixed configuration of 12 blocks × 10 lines, paired block bootstrap, with complete samples and SMT interference groups being retained.',
        'Negative results will also be retained; all comparisons can be found in paired.json. For static audits and input identities, please refer to each spec.json file.']
    report.write_text('\n'.join(lines)+'\n');files.append(report)
    (out/'manifest.json').write_text(json.dumps(dict(workload=SCALE_WORKLOAD,profile=profile,sampled_artifacts=identity,plot_sha256=sha(Path(__file__)),
        inputs={name:{f:sha(batch/name/f) for f in ('spec.json','summary.json','transactions.csv','blocks.csv','paired.json')} for name in names},
        artifacts={str(p.relative_to(out)):sha(p) for p in files}),indent=2)+'\n')
    print('LIGHT SCALE FIGURES COMPLETE',out,flush=True)
