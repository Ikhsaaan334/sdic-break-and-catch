#!/usr/bin/env bash
# Gate integrity check, built from git + standard shell tools only (no third-party tool).
#
#   bash security/check-gate-integrity.sh <base commit> <head commit>
#
# A pull request may change the application, but on its own it may not change the files that decide
# how a change is checked, built and deployed: the workflows, the security scripts, the deploy and
# test scripts, the Dockerfile and the dependency files. Such a change passes only when the pull
# request carries the label "gate-change", or when Dependabot opened it. Both facts come from
# GitHub, through the environment:
#   PR_AUTHOR          login of the author of the pull request
#   GATE_CHANGE_LABEL  "true" when the pull request carries the label "gate-change"
#
# The comparison starts at the common ancestor of the two commits, so it holds exactly what the
# pull request changes, even when the target branch moved on in the meantime.
# Fails closed: a commit that cannot be read counts as a violation.
set -uo pipefail

BASE="${1:?usage: check-gate-integrity.sh <base commit> <head commit>}"
HEAD="${2:?usage: check-gate-integrity.sh <base commit> <head commit>}"
LABEL="gate-change"
TRUSTED_AUTHOR="dependabot[bot]"

PROTECTED=( # glob patterns, matched against the whole path of every changed file.
  # Quoted on purpose: unquoted, the shell would replace them by the file names that happen to
  # exist when the script starts, and a new file would never match.
  ".github/*" "security/*" "scripts/*" "test/*"
  Dockerfile package.json package-lock.json .npmrc .gitattributes .gitignore .dockerignore
)

errors=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; errors=$((errors + 1)); }

protected() { # <path>
  local pattern
  for pattern in "${PROTECTED[@]}"; do
    # The entry is a glob on purpose: .github/* also covers .github/workflows/pipeline.yml
    [[ "$1" == $pattern ]] && return 0
  done
  return 1
}

exempt() { # prints why, and returns success when this pull request may change gate files
  if [ "${PR_AUTHOR:-}" = "$TRUSTED_AUTHOR" ]; then
    echo "opened by $TRUSTED_AUTHOR"
    return 0
  fi
  if [ "${GATE_CHANGE_LABEL:-}" = "true" ]; then
    echo "labelled $LABEL"
    return 0
  fi
  return 1
}

cd "$(git rev-parse --show-toplevel)" || exit 2
list="$(mktemp)"
trap 'rm -f "$list"' EXIT

for commit in "$BASE" "$HEAD"; do
  if ! git rev-parse --verify --quiet "$commit^{commit}" >/dev/null; then
    fail "commit $commit is not available, cannot compare"
    exit 1
  fi
done
if ! merge_base="$(git merge-base "$BASE" "$HEAD")"; then
  fail "the base and the head of the pull request have no common ancestor, cannot compare"
  exit 1
fi
# NUL separated, because a file name may contain spaces or line breaks. Without rename detection a
# renamed file counts as two changed paths, so moving one into or out of a protected place is seen.
if ! git diff --name-only --no-renames -z "$merge_base" "$HEAD" >"$list"; then
  fail "git could not list the changed files"
  exit 1
fi

count=0
while IFS= read -r -d '' path; do
  count=$((count + 1))
  if protected "$path"; then
    reason="$(exempt || true)"
    if [ -n "$reason" ]; then
      echo "ALLOWED  $path ($reason)"
    else
      fail "$path decides how a change is checked, built or deployed; change it only with the label \"$LABEL\""
    fi
  fi
done <"$list"

echo
if [ "$errors" -gt 0 ]; then
  echo "$errors file(s) that define the gates were changed without the label \"$LABEL\""
  echo "Gate integrity check failed"
  exit 1
fi
pass "$count file(s) changed, none of them defines a gate"
echo "Gate integrity check passed"
