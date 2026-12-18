#!/usr/bin/env bash
# Check the tracked tree (or explicit build output dirs) without printing matches.
set -euo pipefail
paths=()
if (($#)); then
  while IFS= read -r -d '' path; do paths+=("$path"); done < <(find "$@" -type f -print0)
else
  while IFS= read -r -d '' path; do paths+=("$path"); done < <(git ls-files -z)
fi
((${#paths[@]})) || { echo 'No audit inputs' >&2; exit 1; }
pattern='[a-z0-9_.-]+[.]sherwoodcallaway[.]com'
if [[ -n "${PUBLIC_AUDIT_EXTRA_REGEX:-}" ]]; then pattern="$pattern|$PUBLIC_AUDIT_EXTRA_REGEX"; fi
failed=0
for path in "${paths[@]}"; do
  matches=$(LC_ALL=C grep -aiE "$pattern" -- "$path") || { rc=$?; [[ $rc == 1 ]] || exit "$rc"; continue; }
  case "$path" in
    AGENTS.md|apps/web/AGENTS.md)
      # The GUI generator links to the already-public Storybook for the public GUI project.
      permitted='For projects using `@shcallaway/gui` (design system, Storybook at https://gui.'
      permitted+='sherwoodcallaway.com), prefer the documented components and tokens over local equivalents.'
      if [[ $matches == "$permitted" ]]; then continue; fi
      ;;
  esac
  printf 'Disallowed deployment identifier in %s\n' "$path" >&2
  failed=1
done
exit "$failed"
