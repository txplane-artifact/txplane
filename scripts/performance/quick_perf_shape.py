"""Derive shape/application handoffs from a verified sensitive image. Reuse the modules and regenerate the plan, entries and supplementary materials. The caller verifies source, toolchain and build identity before calling derive_handoff(source_handoff, output, profile).
Tests: python3 -B scripts/tests/test_quick_perf_shape.py.
"""
from copy import deepcopy
from pathlib import Path
import shutil
import tempfile

import sensitive_workloads as sensitive
import shape_workloads as shape
from t6_scan import encoded, inside, manifest_from_abi, read, require, sha


def derive_handoff(source_handoff, output, profile):
    """Derive only metadata from an already admitted immutable member bundle."""
    return _derive(source_handoff, output, shape.plan(profile), shape.check_snapshot)


def derive_application_handoff(source_handoff, output, profile, bpa_packer, objdump, source_root):
    """Reuse Sensitive members; freeze and verify only freshly built Market extras."""
    import application_workloads as application
    from application_market import freeze_extra
    bpa_packer, objdump = Path(bpa_packer), Path(objdump)

    def add_market(save, selected, temporary, updated):
        entries = freeze_extra(save, Path(source_root), selected, bpa_packer, objdump, temporary)
        updated["quick_perf_derivation"]["additional_tools_sha256"] = {
            "bpa": sha(bpa_packer.read_bytes()), "objdump": sha(objdump.read_bytes())}
        return entries

    return _derive(source_handoff, output, application.plan(profile), application.check_snapshot, add_market)


def _derive(source_handoff, output, selected, check_result, add_extra=None):
    source, destination = Path(source_handoff), Path(output)
    require(source.is_dir() and not source.is_symlink(), "shape source must be a real handoff directory")
    require(not any(path.is_symlink() for path in source.rglob("*")), "shape source may not contain symlinks")
    require(not destination.exists() and not destination.is_symlink(), "refusing to overwrite shape handoff")
    require(not destination.resolve().is_relative_to(source.resolve()), "shape output cannot be inside source handoff")
    source_plan = read(source / "plan.json")
    schema = source_plan.get("schema")
    require(schema in ("txplane.sensitive.plan.v1", "txplane.shape.plan.v1"), "unsupported shape source plan")
    manifest = (shape.check_snapshot if schema == "txplane.shape.plan.v1" else sensitive.check_snapshot)(source)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".shape-handoff-", dir=destination.parent) as temporary:
        staged = Path(temporary) / "handoff"
        staged.mkdir()
        # Use only the validated role inventory. The final canonical validator
        # checks copied bytes against the original hashes before publication.
        for name in manifest["files"]:
            if name == "plan.json":
                continue
            target = inside(staged, name)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(inside(source, name), target)
        updated = deepcopy(manifest)
        plan_bytes = encoded(selected)
        (staged / "plan.json").write_bytes(plan_bytes)
        updated["files"]["plan.json"] = {"size": len(plan_bytes), "sha256": sha(plan_bytes)}
        updated["plan_sha256"] = sha(plan_bytes)
        metadata = {member: manifest_from_abi(staged / "members" / member / "out/package.abi")
                    for member in sensitive.MODULES}
        updated["entries"] = {cell["id"]: sensitive.entry_metadata(metadata[cell["module"]], cell)
                              for cell in selected["cells"] if cell["module"] in metadata}
        if selected["schema"] == "txplane.shape.plan.v1":
            state_elf = (staged / "members/state/out/state.so").read_bytes()
            bench_elf = (staged / "members/bench/out/bench.so").read_bytes()
            updated["shape_ranges"] = {
                "object_scan": sensitive.function_range(state_elf, "perf_object_scan"),
                "object_scan_words": sensitive.function_words(state_elf, "perf_object_scan"),
                "compute": sensitive.function_range(bench_elf, "perf_compute_shape")}
        updated["quick_perf_derivation"] = {
            "schema": "txplane.quick-perf.shape-derivation.v1",
            "source_manifest_sha256": sha((source / "manifest.json").read_bytes()),
            "source_plan_sha256": manifest["plan_sha256"],
            "method": "validated-members; canonical-plan; fresh-entry-and-ELF-ranges",
            "target_plan_schema": selected["schema"]}
        if add_extra is not None:
            def save(name, content):
                require(bool(content), f"empty derived artifact: {name}")
                target = inside(staged, name)
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("xb") as stream:
                    stream.write(content)
                updated["files"][name] = {"size": len(content), "sha256": sha(content)}
                return target
            updated["entries"].update(add_extra(save, selected, Path(temporary), updated))
        require(set(updated["entries"]) == {cell["id"] for cell in selected["cells"]},
                "derived plan has missing or extra entries")
        (staged / "manifest.json").write_bytes(encoded(updated))
        checked = check_result(staged)
        # Rename only a fully checked snapshot. Failed derivation never leaves
        # a partly published destination that a later run could mistake for a hit.
        require(not destination.exists() and not destination.is_symlink(), "shape output appeared during preparation")
        staged.rename(destination)
        return checked
