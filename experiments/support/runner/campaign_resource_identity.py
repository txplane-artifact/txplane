"""Current resource-policy identity, independent of Git and Markdown rendering."""
import json
from pathlib import Path

from campaign_policy import digest, require, sha

POLICY = 'txplane.campaign-resources.v4'
FIELDS = ('id','experiment','phase','cpus','build_jobs','memory_bytes','io_slots','intra','depends_on','measurement_scope')


def projection(rows):
    return [{key: row[key] for key in FIELDS} for row in rows]


def validate(value, host, *, strategy='inner-first', path=None, scope=None):
    from campaign_recommend import allocation, catalog
    require(value.get('schema')=='txplane.campaign-resource-proposal.v1' and
            value.get('policy_revision')==POLICY,
            'historical/unknown resource proposal; generate current inner-first resources')
    require(value.get('strategy')==strategy, 'resource strategy differs; do not mix historical/mixed and inner-first allocations')
    selected=value.get('resource_scope')
    require(selected in ('main','e04-only') and (scope is None or scope==selected),
            'resource scope differs; E04 requires a separate e04-only campaign')
    if path:
        require(not (Path(path).parent/'HISTORY.json').exists(), 'historical bundle is read-only; generate current resources')
        bundle=Path(path).parent/'resource-bundle.json'
        table=Path(path).parent/'resource-recommendations.md'
        require(bundle.is_file() and table.is_file(),'missing resource table/JSON bundle; regenerate both together')
        record=json.loads(bundle.read_text())
        require(record.get('schema')=='txplane.resource-bundle.v1' and
                record.get('json_sha256')==sha(path) and
                record.get('table_sha256')==sha(table),
                'resource table/JSON bundle mismatch; regenerate both together')
    require(digest({str(k):v for k,v in value['topology'].items()})==digest({str(k):v for k,v in host.items()}),
            'resource proposal belongs to different host topology/affinity/frequency settings; regenerate it')
    lanes=allocation(host,{int(k):v for k,v in value['allocation_cpu_busy_percent'].items()},strategy,selected)
    require(lanes==value['lanes'],'resource CPU pools differ from the declared policy')
    expected=catalog(lanes,value['allocation_memory_bytes'],strategy,selected)
    require(projection(value['jobs'])==projection(expected),'resource catalog differs from current scheduling rules')
    require(value['resources']==dict(memory_bytes=int(value['allocation_memory_bytes']*.7),io_slots=8),
            'resource total budget differs from its observation')
    require(value.get('catalog_sha256')==digest(projection(expected)), 'resource catalog identity changed')
    return value


def check_plan(plan, host):
    """Only explicitly resource-bound plans have a resource proposal to replay.

    Standalone explicit command plans retain their existing semantics; they are
    labelled explicit in views and are never presented as generated inner-first.
    """
    ref=plan.get('resource_proposal')
    if not ref:return
    require(sha(ref['path'])==ref['sha256'],'frozen resource proposal changed')
    value=validate(json.loads(Path(ref['path']).read_text()),host,path=ref['path'])
    require(plan.get('scheduling_policy')==dict(revision=POLICY,strategy='inner-first',scope=value['resource_scope'],
            catalog_sha256=value['catalog_sha256']), 'frozen scheduling policy changed or is historical')
    rows={j['id']:j for j in value['jobs']};names={j['id'] for j in plan['jobs']}
    require(plan['resources']==value['resources'],'frozen total resource budget changed')
    for job in plan['jobs']:
        require(job['id'] in rows,'job absent from the bound current catalog')
        row=rows[job['id']]
        for key in ('experiment','phase','cpus','build_jobs','memory_bytes','io_slots','measurement_scope'):
            require(job.get(key)==row[key],'frozen resource row changed: '+job['id']+'/'+key)
        for key in ('workers','measurement_workers'):
            require(job.get('intra',{}).get(key)==row['intra'][key],'frozen inner budget changed: '+job['id'])
        require(all(key in ('controls','qualifications','timing_policy') or row['intra'].get(key)==value
                    for key,value in job.get('intra',{}).items()),'frozen inner resource overrides changed: '+job['id'])
        dependencies=names-{job['id']} if job['experiment']=='E10' else set(row['depends_on'])
        covered=set(job['depends_on'])
        if job['experiment']=='E10':
            covered.update(job.get('wait_for',[]))
        require(dependencies<=covered,'frozen prerequisites were removed: '+job['id'])
