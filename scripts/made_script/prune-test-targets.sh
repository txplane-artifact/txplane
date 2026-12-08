#!/usr/bin/env bash
# Inspect or explicitly remove rebuildable verification Cargo caches.
# It never removes acceptance evidence, developer target/debug, source, or log/.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
MODE=dry-run
declare -a SCOPES=()

usage() {
  cat <<'EOF'
Usage: scripts/made_script/prune-test-targets.sh [--scope NAME ...] [--dry-run|--apply]

Rebuildable cache scopes:
  verify-cargo             target/verify-cargo
  t10-cargo                target/t10-cargo
  acceptance-build-cache   target/acceptance-build-cache
  all                      all three scopes (default)

The default is --dry-run.  --apply removes only the exact selected cache
directories after path and symlink checks.  It never removes test evidence,
target/debug, source files, Git data, or log/.
Run only when no verification or Cargo build is using the selected cache.
EOF
}

add_scope() {
  case "$1" in
    verify-cargo|t10-cargo|acceptance-build-cache) SCOPES+=("$1") ;;
    all) SCOPES=(verify-cargo t10-cargo acceptance-build-cache) ;;
    *) printf 'unknown cache scope: %s\n' "$1" >&2; exit 2 ;;
  esac
}

while (($#)); do
  case "$1" in
    --scope)
      [[ $# -ge 2 ]] || { printf '%s\n' '--scope requires a value' >&2; exit 2; }
      add_scope "$2"
      shift 2
      ;;
    --dry-run) MODE=dry-run; shift ;;
    --apply) MODE=apply; shift ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ ${#SCOPES[@]} == 0 ]]; then
  add_scope all
fi

repo_real="$(realpath "$REPO_ROOT")"
target_real="$repo_real/target"
declare -A SEEN=()

for scope in "${SCOPES[@]}"; do
  [[ -z "${SEEN[$scope]:-}" ]] || continue
  SEEN["$scope"]=1
  cache="$target_real/$scope"
  if [[ ! -e "$cache" ]]; then
    printf 'SKIP scope=%s reason=missing path=%s\n' "$scope" "$cache"
    continue
  fi
  [[ -d "$cache" && ! -L "$cache" ]] || {
    printf 'REFUSE scope=%s reason=not-a-real-directory path=%s\n' "$scope" "$cache" >&2
    exit 2
  }
  cache_real="$(realpath "$cache")"
  [[ "$cache_real" == "$target_real/$scope" ]] || {
    printf 'REFUSE scope=%s reason=unexpected-resolved-path path=%s\n' "$scope" "$cache_real" >&2
    exit 2
  }
  size="$(du -sh "$cache_real" | awk '{print $1}')"
  printf '%s scope=%s size=%s path=%s\n' "${MODE^^}" "$scope" "$size" "$cache_real"
  [[ "$MODE" == apply ]] || continue

  # The shared acceptance cache has one compiler lease.  Do not clear it while
  # an acceptance run owns that lease; the other caches are caller-exclusive.
  if [[ "$scope" == acceptance-build-cache ]]; then
    command -v flock >/dev/null || { printf '%s\n' 'flock is required to prune acceptance-build-cache' >&2; exit 2; }
    exec {cache_lock}>"$cache_real/compiler.lock"
    flock -n "$cache_lock" || {
      printf 'REFUSE scope=%s reason=active-compiler-lease\n' "$scope" >&2
      exit 2
    }
  fi
  rm -rf -- "$cache_real"
  printf 'REMOVED scope=%s path=%s\n' "$scope" "$cache_real"
done
