#!/usr/bin/env bash
set -euo pipefail

if (($# == 0)); then
    echo "usage: check_v4_assembly_offsets.sh --v4 FILE... --all FILE..." >&2
    exit 2
fi

declare -A v4_sources=()
declare -A all_sources=()
mode=
for source in "$@"; do
    case "$source" in
        --v4) mode=v4; continue ;;
        --legacy) echo 'legacy SECURITY assembly is retired' >&2; exit 2 ;;
        --all) mode=all; continue ;;
    esac
    if [[ -z "$mode" ]]; then
        echo "source appears before a classification flag: $source" >&2
        exit 2
    fi
    case "$mode" in
        v4) v4_sources["$source"]=1 ;;
        all) all_sources["$source"]=1 ;;
    esac
done

failed=0
numeric_abi_displacement='\b(?:lbu?|lhu?|lw|sbu?|shu?|sw)\s+[^,]+,\s*(?:-?(?:0[xX][0-9A-Fa-f]+|[0-9]+))?\((?!sp\b)[^)]+\)'
for source in "${!all_sources[@]}"; do
    is_v4=${v4_sources["$source"]+yes}
    if [[ -z "$is_v4" ]]; then
        echo "$source: unclassified assembly source; add it to V4_ASM_SOURCES" >&2
        failed=1
    fi
done

for source in "${!v4_sources[@]}"; do
    if [[ -z "${all_sources["$source"]+yes}" ]]; then
        echo "$source: classified source does not exist" >&2
        failed=1
    fi
done

for source in "${!v4_sources[@]}"; do
    if [[ "$source" == legacy-fixtures/* ]]; then
        echo "$source: Hook V4 source must not live under legacy-fixtures/" >&2
        failed=1
    fi
    if ! rg -q '^\s*\.include "security_hook_v4_asm\.inc"' "$source"; then
        echo "$source: missing security_hook_v4_asm.inc" >&2
        failed=1
    fi
    if rg --pcre2 -n '^\s*\.(?:equ|set)\s+' "$source"; then
        echo "$source: hand-maintained .equ/.set is forbidden in Hook V4 modules" >&2
        failed=1
    fi
    if rg --pcre2 -n "$numeric_abi_displacement" "$source"; then
        echo "$source: numeric non-stack memory displacement is forbidden; use the generated ABI include" >&2
        failed=1
    fi
done

shared_include=security_hook_v4_asm.inc
if rg --pcre2 -n '^\s*\.(?:equ|set)\s+' "$shared_include"; then
    echo "$shared_include: hand-maintained .equ/.set is forbidden" >&2
    failed=1
fi
if rg --pcre2 -n "$numeric_abi_displacement" "$shared_include"; then
    echo "$shared_include: numeric non-stack memory displacement is forbidden" >&2
    failed=1
fi

exit "$failed"
