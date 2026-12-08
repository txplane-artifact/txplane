"""Read-only admission of the published host25 E09 inputs before allocating a run."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

from e09_timing import ROOT, checked_artifact_origin
import e09_cases
import e09_executor
import e09_holdout
from build_storage import source_identity
from e01_build import sha
from e09_executor import BACKENDS, read
from txplane_config.integration import require_clean_kernel


def match(path, expected):
    if sha(path) != expected:
        raise ValueError(f"The SHA-256 hash does not match the published record. Please check {path}")


def note(message):
    print(message, file=sys.stderr, flush=True)


def check_drivers(executors):
    builds = executors / "builds"
    paths = [builds / backend / arm for backend in BACKENDS for arm in ("off", "on")]
    environment = {k: v for k, v in os.environ.items() if not k.startswith("TXPLANE_")}
    environment["TXPLANE_REPORT_MEMORY_BACKEND"] = "0"
    for path in [*paths, builds / "reference"]:
        actual = subprocess.check_output([path / "driver", "--capabilities"], env=environment, timeout=15)
        if json.loads(actual) != read(path / "build.json")["capabilities"]:
            raise ValueError(f"The actual backend or timing capability of the executor does not match the information in the receipt. Please check {path}")


def check_guest(case, source, receipt, common_image, current_sources):
    path = source / "manifest.json"
    match(path, receipt["manifest_sha256"])
    manifest = read(path)
    if (manifest["options"]["workload"] != e09_cases.workload(case)
            or tuple(manifest["options"]["members"]) != e09_cases.members(case)):
        raise ValueError(f"{case} The constructed load or module does not match the current registration")
    checked_artifact_origin(ROOT, source, manifest, current_sources=current_sources)
    require_clean_kernel(source / "kernel.elf")
    image = e09_holdout.kernel_image_sha256(source / "kernel.elf")
    products = manifest["artifacts"]
    if (products["kernel.elf"] != receipt["admitted_elf_sha256"]
            or products["smoke.bpa"] != receipt["admitted_bpa_sha256"]
            or image != receipt["admitted_image_sha256"] or image != common_image):
        raise ValueError("The business package or Kernel image does not match the admission receipt")
    return products["smoke.bpa"]


def verify(args):
    if any(os.environ.get(k) for k in ("LD_PRELOAD", "LD_AUDIT", "LLVM_PROFILE_FILE")):
        raise ValueError("The external instrumentation is enabled in the current environment, making it impossible to reproduce the frozen executor issue")
    cpu = read(args.publication / "commands.json")["cpu"]
    if cpu not in os.sched_getaffinity(0):
        raise ValueError(f"The CPU registered in this agreement {cpu} Not within the current allowed range")

    pub = args.publication
    holdout = read(pub / "holdout/protocol.json")
    cohort = read(pub / "holdout/cohort.json")
    pairing = pub / "pairing-rule.json"
    selection = args.base / "e09-cohort-preregistered.toml"
    hashes = {
        pairing: read(pub / "block-decision.json")["rule_sha256"],
        args.base / "e09_precision.py": read(pairing)["analysis_sha256"],
        selection: cohort["selection_sha256"],
        args.executors / "executor.json": cohort["executor_sha256"],
    }
    for path, expected in hashes.items():
        match(path, expected)
    study = e09_cases.study("E09-PGO-HOLDOUT")[1]
    if (study["training"] != e09_cases.toml(args.executors / "training-plan.toml")["training"]
            or study["metric"] != holdout["study_definition"]["metric"]
            or any(study[k] != holdout[k] for k in ("seed", "bootstrap_draws"))):
        raise ValueError("The current training formula or paired statistics protocol does not match the baseline")

    bundle = e09_executor.open_executor(ROOT, args.executors, BACKENDS)
    # Cache/acceptance maintenance is not a change to the frozen executable.
    # open_executor verifies native sources, paired compiler flags, profiles,
    # original process records and every sealed product; retain that provenance.
    for path in [args.executors/'builds'/backend/arm/'build.json' for backend in BACKENDS
                 for arm in ('off','on','generate')]+[args.executors/'builds/reference/build.json']:
        e09_executor.verify_current_recipe(ROOT,read(path))
    check_drivers(args.executors)
    raw = sum(len(side["raw"]) for side in bundle["backends"].values())
    note(f"The executor can be reused. Confirmed {len(bundle['hashes'])} Summary of the item file, {raw} Receipt of training count and two backend profiles,"
         "4 activation/ inactivation actuators and 1 reference actuator can be activated.")

    live = e09_holdout.select(ROOT, SimpleNamespace(cohort=selection, case=None, executors=args.executors), bundle)
    cases = [case for case, row in live["cases"].items() if not row["exclusion"]]
    if set(live["cases"]) != set(cohort["cases"]) or cases != holdout["cases"]:
        raise ValueError("The currently measurable list of reservations does not match the release protocol")
    for case, row in live["cases"].items():
        for key in ("category", "family", "weight", "members", "training_aliases", "contract", "exclusion"):
            if row[key] != cohort["cases"][case][key]:
                raise ValueError(f"{case} Check if the registration for the reserved artifact has changed {key}")

    registered = {r["case"]: r for r in read(pub / "registered-inputs.json")["applications"]}
    if args.mode == "full":
        service = read(pub / "application/protocol.json")
        ready = {k for k, v in e09_cases.CATALOG.items() if v["status"] == "ready"}
        if (ready != set(registered) or list(e09_cases.PRIMARY) != service["cases"]
                or e09_cases.PRIMARY != service["primary_operations"]):
            raise ValueError("The current list of functions or service timing operations does not comply with the release protocol")
        cases = service["cases"]
    spec_cases = registered if args.mode == "full" else cases
    for case in spec_cases:
        if e09_cases.spec_digest(case) != registered[case]["spec_sha256"]:
            raise ValueError(f"{case} The business input does not match the receipt")
    if args.mode == "full":
        note(f"Verified {len(registered)} Input registration for feature cases.")

    admission = read(pub / "kernel-admission.json")["result"]
    training_guests = {row["bpa_sha256"] for side in bundle["backends"].values() for row in side["inputs"].values()}
    files = source_identity(ROOT)
    for case in cases:
        source = args.artifacts / "artifacts" / case
        receipt = admission["receipts"][case]
        try:
            guest = check_guest(case, source, receipt, admission["common_kernel_image_sha256"], files)
            if case in holdout["cases"]:
                operations = e09_holdout.successful(read(ROOT / e09_cases.specification(case)))
                if guest in training_guests or operations != holdout["primary_operations"][case]:
                    raise ValueError("The range of time for overlapping training sets or successful trades changes")
        except (ValueError, OSError) as exc:
            raise ValueError(f"{case} Infeasible, {exc}") from exc
        hashes[source / "manifest.json"] = receipt["manifest_sha256"]
    note(f"Verified {len(cases)} Receipt of each guest, each kernel ELF, the jointly produced kernel load image, the original build receipt, and the current source code configuration.")
    return hashes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("pgo", "full"))
    for name in ("base", "publication", "executors", "artifacts"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    try:
        for path, digest in verify(args).items():
            print(f"{digest}  {path}")
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        note(f"E09: Freeze the failed pre-check artifacts.{exc}")
        note("When the artifact is missing or damaged, retrieve the original with the same digest for rechecking. Update the corresponding artifact or record according to E09 implementation documents when the source, input, or protocol changes.")
        return 1
    note(f"E09 {args.mode} Frozen artifacts can be reused.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
