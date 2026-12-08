"""Source and artifact identity, resource evidence and relocation for G7."""
from pathlib import Path
import shutil

from build_storage import verify_provenance
from e05_experiment import read, require
from e07_g7_build import check_build, sha
from e07_g7_contract import MODES, scenes
from e07_g7_experiment import copy_build
from science_acceptance import stage_record


def read_admission_checks(directory):
    checks = stage_record(read(Path(directory)/'checks.json'))
    for key in ('isolation', 'calibration', 'production_calibration', 'calibration_disclosure', 'measurement_disclosure'):
        if key in checks:
            checks[key] = stage_record(checks[key])
    return checks


def equivalent_build(candidate, reference, *, calibration=False):
    candidate,reference=Path(candidate),Path(reference)
    a,b=(check_build(p) for p in (candidate,reference))
    selected=set(b['variants'])
    if calibration:
        # Calibration uses only clean/T-off; an early five-off build is valid
        # evidence for those exact bytes after the other eight builds finish.
        require(selected in (set(a['variants']),{'clean-off',*(m+'-off' for m in MODES)}),
                'G7 calibration build population differs')
    else:
        require(selected==set(a['variants']),'G7 evidence build population differs')
    require(all(a['variants'].get(n)==b['variants'][n] for n in selected),
            'G7 evidence executable identities differ')
    for name,file in (('kernel','kernel.elf'),('guest','guest.bpa')):
        require(sha(candidate/name/file)==sha(reference/name/file),'G7 evidence guest/Kernel differs')
    current,old=(verify_provenance(p/'provenance')['files'] for p in (candidate,reference))
    names={n for build in (a,b) for component in build['components'].values()
           for n in component['inputs']['files'] if not n.endswith('.py')}
    require(all(current.get(n)==old.get(n) and current.get(n) is not None for n in names),
            'G7 evidence compilation sources differ beyond Python build recipes')
    return dict(candidate_manifest_sha256=sha(candidate/'manifest.json'),
        original_manifest_sha256=sha(reference/'manifest.json'),
        identical_executables=len(selected),identical_guests=2,
        non_python_compilation_inputs=len(names),transactions_reexecuted=False)


def resources(semantics, quick):
    """Actual constructor/activation evidence and whole-process resource limit.

    Metrics are reported at their measured scope, not extrapolated from D/N.
    In particular a selected View's mapped pages are not unique resident pages.
    """
    semantics=Path(semantics);rows=[]
    for scene in scenes():
        for mode in MODES:
            name=f'organization-{scene["id"]}-{mode}-trace'
            folder=semantics/'raw'/name;raw=read(folder/'result.json');attempt=read(folder/'attempt.json')
            require('--as=4294967296' in attempt['argv'],'G7 diagnostic process budget differs')
            for tx in raw['transactions'][1:]:
                probe=tx['execution_resources'];counts,peak=probe['counts'],probe['peak']
                frames=scene['calls']*(2 if scene['semantic']=='rw' else 1)+1
                depth=scene['depth']+(1 if scene['semantic']=='rw' else 0)
                require(counts['frame.activate']==frames and peak['active_frames']==depth and
                    peak['kernel']==1,'G7 resource activation/depth differs')
                if mode=='F':
                    require(counts['user.construct']==counts['user.destroy']==frames and
                        peak['active_user_instances']==depth,'G7 F is not per-frame construction')
                elif mode=='P':
                    require(peak['active_user_instances']==depth and
                        (tx['role']=='cold' or counts.get('pool.checkout_idle',0)>0),'G7 P missing actual idle reuse')
                elif mode=='H':
                    require(peak['active_user_instances']==1 and peak['active_contexts']==depth and
                        counts['context.construct']==counts['context.destroy']==frames,
                        'G7 H is not a shared executor with independent frames')
                sizes={}
                for event in probe['events']:
                    if event['operation']=='construct':sizes.setdefault(event['kind'],set()).add(event['value'])
                for _,kind,size in probe['initial_resources']:sizes.setdefault(kind,set()).add(size)
                rows.append(dict(scene=scene['id'],mode=mode,role=tx['role'],
                    counts=counts,peak=peak,container_bytes_by_kind={k:sorted(v) for k,v in sizes.items()},
                    inclusive_diagnostic_ns=probe['inclusive_ns'],
                    canonical_copied_bytes=tx['receipt']['copied_bytes'],
                    whole_process_peak_rss_kib=raw['process_memory']['peak_rss_kib'],
                    selected_user_mapping_pages=dict(private=peak.get('selected_private_pages'),
                        object=peak.get('selected_object_pages')),
                    raw_sha256=sha(folder/'result.json')))
    if quick is not None:
        quick = Path(quick)
        for job in read(quick/'run.json')['plan']['jobs']:
            attempt=read(quick/'raw'/job['id']/'attempt.json')
            require('--as=4294967296' in attempt['argv'],'G7 main process budget differs')
    return dict(status='PASS',effective_paths=list(MODES),structurally_equivalent=False,rows=rows,
        resource_limit=dict(kind='RLIMIT_AS',bytes=4294967296,
            scope='entire process: Kernel, all USER executors, paused contexts, idle pools, ledger and buffers'),
        accounting_scope=dict(container_bytes='size_of owned container only; dynamic allocations excluded',
            mapped_pages='peak of one selected USER View; not summed across frames or instances',
            rss='whole diagnostic process including deployment, ledger, receipts and probes',
            timings='inclusive nested brackets; do not sum or substitute for off end-to-end',
            copy_bytes='canonical receipt counter; does not attribute individual parameter/object transports'),
        unavailable=['Kernel private physical pages','unique USER private physical pages',
            'per-resource dynamic heap bytes','per-resource RSS','process virtual reservation peak',
            'isolated FrameHistory/Grant/Effect host heap bytes','resolved per-boundary transport bytes'],
        unsupported_claims=['total private-page reduction','heap memory savings','resident memory savings'])


def copy_run(source,destination,*,family):
    """Copy sealed inputs/raw, excluding mutable Cargo/guest work directories."""
    source,destination=Path(source),Path(destination);destination.mkdir()
    for name in ('source.json','source.patch','run.json','prepare.json'):
        shutil.copy2(source/name,destination/name)
    for name in ('raw','records','replay'):shutil.copytree(source/name,destination/name)
    copy_build(source/'build',destination/'build')
    if family=='quick':shutil.copytree(source/'design',destination/'design')
    if family=='semantics':
        fixture=destination/'fixture';fixture.mkdir()
        manifest=read(source/'fixture/manifest.json')
        for name in ('manifest.json',*manifest['artifacts']):
            shutil.copy2(source/'fixture'/name,fixture/name)
