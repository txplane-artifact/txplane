"""Install multi-variant reports behind the canonical compare_versions.py entry."""
import argparse
import difflib
import hashlib
import json
from pathlib import Path
import shutil
ROOT = Path(__file__).resolve().parents[2]
MARKER = '# TXPLANE_SELECTED_VARIANTS_V1'


def adapt(source):
    if MARKER in source:
        return source
    changes = [
        ('    args=parser.parse_args()', "    # TXPLANE_SELECTED_VARIANTS_V1\n    parser.add_argument('--variants-manifest', type=Path, help='Offline selected-case comparison of two or more independently audited variants.')\n    args=parser.parse_args()"),
        ("    normalize_cli_paths(args, __file__, ('report_output','preparation_timing'))", "    normalize_cli_paths(args, __file__, ('report_output','preparation_timing','variants_manifest'))\n    require(not args.variants_manifest or not (args.inspect_arm or args.inspect_backend or args.plots_only or args.append_document), 'Variant mode cannot inspect legacy arms, redraw legacy plots or append documents')"),
        ('    OUT=args.directory.resolve()', '''    OUT=args.directory.resolve()
    if args.variants_manifest:
        from perf_variant_report import run as compare_variants, review as review_variants
        variant_output=args.report_output or OUT/'comparison'
        if args.report_only:
            require(args.reviewed_plots, 'Variant report-only requires completed visual review')
            variant_result=review_variants(variant_output,args.reviewed_plots)
        else:
            variant_result=compare_variants(args.variants_manifest,variant_output,args.cpu,args.repetitions)
        print(json.dumps(variant_result,ensure_ascii=False));return'''),
    ]
    for old,new in changes:
        if source.count(old) != 1:
            raise ValueError('Comparator integration anchor changed: '+old[:80])
        source=source.replace(old,new)
    compile(source,'compare_versions.py','exec')
    return source


def install(tools, archive):
    tools,archive=Path(tools),Path(archive)
    target=tools/'compare_versions.py';old=target.read_text();new=adapt(old)
    module=Path(__file__).with_name('perf_variant_report.py')
    compile(module.read_text(),str(module),'exec')
    backup=archive/'tools-before';backup.mkdir(parents=True,exist_ok=False)
    for name in ('compare_versions.py','perf_variant_report.py','provenance.json','compare_versions.diff'):
        if (tools/name).exists():shutil.copy2(tools/name,backup/name)
    target.write_text(new);shutil.copy2(module,tools/module.name)
    delta=''.join(difflib.unified_diff(old.splitlines(True),new.splitlines(True),fromfile='before/compare_versions.py',tofile='after/compare_versions.py'))
    (archive/'integration.diff').write_text(delta)
    digest=lambda p:hashlib.sha256(Path(p).read_bytes()).hexdigest()
    provenance=json.loads((tools/'provenance.json').read_text())
    record={'backup':str(backup.resolve()),'diff':str((archive/'integration.diff').resolve()),'diff_sha256':digest(archive/'integration.diff'),
            'tracked_source':str(module),'installed_sha256':{name:digest(tools/name) for name in ('compare_versions.py',module.name)},
            'scope':'Explicit selected-case multi-variant mode; existing full-panel comparison checks unchanged.'}
    provenance['selected_variants_adaptation']=record
    provenance.setdefault('tool_sha256',{}).update(record['installed_sha256'])
    (tools/'provenance.json').write_text(json.dumps(provenance,ensure_ascii=False,indent=2)+'\n')
    original=provenance.get('original_path')
    if original and Path(original).is_file():
        (tools/'compare_versions.diff').write_text(''.join(difflib.unified_diff(Path(original).read_text().splitlines(True),new.splitlines(True),fromfile=original,tofile='tools/compare_versions.py')))
    return record


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--tools',type=Path,default=Path('target/Txplane-perf-record/tools'))
    p.add_argument('--archive',type=Path,required=True)
    args=p.parse_args();resolve=lambda path:path if path.is_absolute() else ROOT/path
    print(json.dumps(install(resolve(args.tools),resolve(args.archive)),ensure_ascii=False,indent=2))


if __name__=='__main__':main()
