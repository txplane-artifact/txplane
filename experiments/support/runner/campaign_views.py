"""Generate all CPU views from the exact frozen execution plan, never a catalog.

No live topology discovery, resource allocation, native execution or sampling.
The plan hash links the graph, projection and later launch receipts.
"""
import argparse
import html
import json
from pathlib import Path

from campaign_policy import require, sha
from component_reuse import write

SCHEMA='txplane.campaign-views.v1'
FILES=('bindings.json','cpu-bindings.svg','cpu-bindings.html')


def project(plan, authority):
    rows=[]
    for job in plan['jobs']:
        frozen=job.get('intra_execution',{})
        rows.append(dict(id=job['id'],experiment=job.get('experiment',job['id']),phase=job.get('phase'),
            cpus=job['cpus'],depends_on=job['depends_on'],argv=job['argv'],
            measurement_scope=job.get('measurement_scope','job'),
            exclusive_preparation=job.get('exclusive_preparation',False),
            exclusive_preparation_reason=job.get('exclusive_preparation_reason'),
            build_pools=frozen.get('build_pools'),build_jobs=frozen.get('build_jobs',job.get('build_jobs',1)),
            functional_pools=frozen.get('functional_pools'),
            measurement_topology=frozen.get('measurement_topology'),timing_policy=frozen.get('timing_policy'),
            anchor=frozen.get('anchor',job.get('measurement_cpu',job['cpus'][0])),
            contract_sha256=frozen.get('sha256'),memory_bytes=job.get('memory_bytes'),io_slots=job.get('io_slots'),
            qualifications=job.get('intra',{}).get('qualifications',[])))
    return dict(schema=SCHEMA,authority=authority,execution_authority=False,formal_sampling=False,
        strategy=plan.get('scheduling_policy',{}).get('strategy','explicit-command-plan'),
        scope=plan.get('scheduling_policy',{}).get('scope','explicit-command-plan'),jobs=rows)


def svg(value):
    # Columns are exact Linux CPU IDs from the plan, not freshly chosen cores.
    cpus=sorted({c for j in value['jobs'] for c in j['cpus']})
    step=26;width=max(1100,330+step*len(cpus)+300);height=225+len(value['jobs'])*30
    parts=[f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}">',
        '<style>text{font-family:"Noto Sans CJK SC","Microsoft YaHei",sans-serif}.job{cursor:pointer}.job.dim{opacity:.18}</style>',
        f'<rect width="{width}" height="{height}" fill="#f7f9fc"/>']
    def text(x,y,s,size=16,color='#172033'):
        parts.append(f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}">{html.escape(str(s))}</text>')
    text(20,36,'Job and CPU assignments',25)
    text(20,64,'schedule-plan.json · '+value['strategy']+' / '+value['scope']+' · '+str(len(value['jobs']))+' registered jobs')
    text(20,90,'SHA-256: '+value['authority']['sha256'],14)
    text(20,117,'Colors show reserved CPUs. Job details and the schedule give concurrency qualifications, fixed pools and run status.',15)
    text(20,145,'Assignments come from the frozen plan. E10 uses its native core counts. E02 workers share the job CPU mask.',15)
    for i,c in enumerate(cpus):text(324+i*step,177,c,12)
    colors={'build':'#2563eb','prepare':'#2563eb','functional':'#6d28d9','measurement':'#b45309','postprocess':'#0f766e'}
    for i,j in enumerate(value['jobs']):
        y=200+i*30;color='#be185d' if j['experiment']=='E10' else colors.get(j['phase'],'#526075')
        parts.append('<g class="job" data-job="'+html.escape(j['id'],quote=True)+'">')
        text(20,y,j['id'])
        for k,c in enumerate(cpus):
            active=c in j['cpus'];x=320+k*step
            parts.append(f'<rect x="{x}" y="{y-17}" width="23" height="22" rx="3" fill="{color if active else "#e8edf4"}"/>')
            if active:text(x+3,y-1,c,12,'#ffffff')
        note=('E10 exclusive' if j['experiment']=='E10' else
              'Exclusive job, serial sampling' if j.get('exclusive_preparation') else
              'Serial sampling' if j['phase']=='measurement' and j['timing_policy']=='serial' else
              'Native parallel qualification required' if j['phase']=='measurement' else
              'Fixed build pools: '+str(len(j['build_pools'] or []))+' × '+str(j['build_jobs']) if j['phase']=='build' else
              'Functional/postprocessing pool limit: '+str(len(j['functional_pools'] or [])))
        text(330+step*len(cpus),y,note,14);parts.append('</g>')
    parts.append('</svg>');return '\n'.join(parts)


def webpage(value, graphic):
    encoded=json.dumps(value,ensure_ascii=False).replace('<','\\u003c')
    return '''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>CPU assignments for the frozen schedule</title>
<style>body{font:16px/1.65 system-ui,sans-serif;background:#f7f9fc;color:#172033;margin:24px}h1{font-size:26px}.box{padding:16px;background:white;border:1px solid #dce3ed;border-radius:10px;margin:14px 0}#diagram{overflow:auto}svg{min-width:1000px;width:100%;height:auto}button{font:inherit;margin:5px;padding:6px;cursor:pointer}.job{cursor:pointer}.dim{opacity:.18}pre{white-space:pre-wrap;overflow-wrap:anywhere}a{color:#1d4ed8}</style>
<h1>CPU assignments for this batch</h1><div class="box">Assignments come from <a href="schedule-plan.json">schedule-plan.json</a> in this directory. Colored cells show reservations. Concurrency and performance require separate run evidence.<br>Plan SHA-256: <code>'''+value['authority']['sha256']+'''</code><br>See <a href="schedule.md">schedule</a>, <a href="bindings.json">CPU bindings (JSON)</a>, <a href="cpu-bindings.svg">standalone diagram (SVG)</a>, <a href="view-manifest.json">view checksums</a>.</div>
<label>Filter jobs <input id="filter" placeholder="e.g. e09 or e07-g2"></label><button id="clear">Clear selection</button><div id="jobs"></div><div id="detail" class="box">Select a job to see its dependencies, native commands and fixed pools.</div><div id="diagram">'''+graphic+'''</div>
<script id="data" type="application/json">'''+encoded+'''</script><script>
const data=JSON.parse(document.getElementById('data').textContent),jobs=new Map(data.jobs.map(j=>[j.id,j]));
const holder=document.getElementById('jobs'),detail=document.getElementById('detail');
function choose(id){detail.textContent='';const pre=document.createElement('pre');pre.textContent=JSON.stringify(jobs.get(id),null,2);detail.appendChild(pre);}
for(const j of data.jobs){const b=document.createElement('button');b.textContent=j.id;b.dataset.job=j.id;b.onclick=()=>choose(j.id);holder.appendChild(b);}
for(const g of document.querySelectorAll('g[data-job]'))g.addEventListener('click',()=>choose(g.dataset.job));
document.getElementById('filter').addEventListener('input',e=>{for(const el of document.querySelectorAll('[data-job]'))el.classList.toggle('dim',!el.dataset.job.includes(e.target.value));});
document.getElementById('clear').onclick=()=>{document.getElementById('filter').value='';for(const el of document.querySelectorAll('[data-job]'))el.classList.remove('dim');detail.textContent='Select a job to see its details.';};
</script></html>'''


def write_views(folder, plan):
    folder=Path(folder);path=folder/'schedule-plan.json'
    require(json.loads(path.read_text())==plan,'views must use the exact frozen schedule-plan.json')
    authority=dict(path='schedule-plan.json',sha256=sha(path))
    value=project(plan,authority);graphic=svg(value)
    write(folder/'bindings.json',value)
    for name,contents in [('cpu-bindings.svg',graphic),('cpu-bindings.html',webpage(value,graphic))]:
        temp=folder/(name+'.new');temp.write_text(contents);temp.replace(folder/name)
    record=dict(schema=SCHEMA,authority=authority,files={name:sha(folder/name) for name in FILES})
    write(folder/'view-manifest.json',record)
    return record


def verify(plan_path, *, required=False):
    path=Path(plan_path);manifest=path.parent/'view-manifest.json'
    if not manifest.exists():
        require(not required,'missing frozen plan views; regenerate from schedule-plan.json')
        return None
    record=json.loads(manifest.read_text())
    require(record.get('schema')==SCHEMA and record['authority']['sha256']==sha(path),
            'graph/plan identity mismatch; regenerate views from the current frozen plan')
    require(set(record['files'])==set(FILES),'view inventory changed')
    for name,expected in record['files'].items():
        require(sha(path.parent/name)==expected,'generated CPU view changed: '+name)
    expected=project(json.loads(path.read_text()),record['authority'])
    require(json.loads((path.parent/'bindings.json').read_text())==expected,'view CPU projection differs from the plan')
    return record


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan',type=Path,required=True)
    parser.add_argument('--verify',action='store_true')
    args=parser.parse_args()
    plan=json.loads(args.plan.read_text())
    require(args.plan.name=='schedule-plan.json' and plan.get('schema')=='txplane.branch-campaign.v1',
            'render only schedule-plan.json; resource suggestions are not execution plans')
    if args.verify:verify(args.plan,required=True)
    else:write_views(args.plan.parent,plan)
