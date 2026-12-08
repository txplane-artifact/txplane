"""Registered suite labels and exact libtest methods for Stable V1 T9."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import subprocess


RUST_NAME = re.compile(r"(?:[A-Za-z_]\w*::)*[A-Za-z_]\w*")


def mapped_suites(mapping):
    if mapping["schema_version"] != 1:
        raise ValueError("unsupported T9 acceptance mapping")
    suites = mapping["integration_suites"] + mapping["stable_v1"]["integration_suites"]
    if not suites:
        raise ValueError("empty T9 suite inventory")
    labels, methods = set(), set()
    for row in suites:
        label, method = row["name"], row["test"]
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", label) or label in labels:
            raise ValueError(f"invalid or duplicate T9 suite label: {label!r}")
        if not RUST_NAME.fullmatch(method) or method in methods:
            raise ValueError(f"invalid or duplicate T9 test method: {method!r}")
        labels.add(label)
        methods.add(method)
    return suites


def selector(mapping, field):
    name = mapping[field]
    if not RUST_NAME.fullmatch(name):
        raise ValueError(f"invalid T9 {field}: {name!r}")
    return name


def check_executable(suites, executable, performance_method, grant_module):
    def listed(*args):
        output = subprocess.check_output([executable, "--list", "--format", "terse", *args], text=True)
        return Counter(line.removesuffix(": test") for line in output.splitlines() if line.endswith(": test"))

    actual, ignored = listed(), listed("--ignored")
    errors = []
    for row in suites:
        name = row["test"]
        if actual[name] != 1 or ignored[name]:
            errors.append(f"{row['name']}: {name} appears {actual[name]} times, ignored {ignored[name]}")
    if actual[performance_method] != 1 or ignored[performance_method] != 1:
        errors.append(f"{performance_method}: expected exactly one explicitly ignored T9 measurement")
    grant_methods = [name for name in actual if name.startswith(grant_module + "::")]
    if not grant_methods or any(actual[name] != 1 or ignored[name] for name in grant_methods):
        errors.append(f"{grant_module}: missing, duplicated or ignored T9 grant oracle")
    if errors:
        raise ValueError("\n".join(errors))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mapping", type=Path)
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--executable", type=Path)
    output.add_argument("--selector", choices=("performance_method", "grant_oracle_module"))
    args = parser.parse_args()
    mapping = json.loads(args.mapping.read_bytes())
    suites = mapped_suites(mapping)
    if args.selector:
        print(selector(mapping, args.selector))
    elif args.executable:
        performance = selector(mapping, "performance_method")
        try:
            check_executable(suites, args.executable, performance, selector(mapping, "grant_oracle_module"))
        except ValueError as error:
            parser.exit(1, "".join(f"INFRA FAIL T9 {reason}\n" for reason in str(error).splitlines()))
        print(f"TXPLANE_E2E_SUMMARY scope=t9-methods mode=list status=PASS methods={len(suites)} performance_method={performance}")
    else:
        for suite in suites:
            print(f"{suite['name']}:{suite['test']}")
