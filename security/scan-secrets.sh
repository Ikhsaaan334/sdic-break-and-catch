#!/usr/bin/env bash
# Secret scanner built from git + grep only (no third-party tool).
#
#   bash security/scan-secrets.sh                     scan every tracked file, as staged (run it after git add)
#   bash security/scan-secrets.sh --history BASE      also scan every file version and commit message of BASE..HEAD
#                                                     (catches a secret that was added and then "deleted")
#   bash security/scan-secrets.sh --range BASE HEAD   the same between two commits, reading git objects only:
#                                                     nothing is checked out, so untrusted commits never run
#
# Findings show file and line only, never the value: a secret printed in a CI log is a leaked secret.
# Binary files are scanned as text with NUL bytes removed, so a secret cannot hide in a UTF-16 file.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

# Each rule: "<name>" "<grep flags>" "<extended regex>" "<where>".
# "where" is "all", or "code" to skip dependency lock files, whose integrity hashes are long random strings by design.
# "Hardcoded secret" reports a quoted value of 8 characters or more after a keyword, "Unquoted secret" an unquoted
# value of 16 or more. Both end at the first character outside the value, so "$ADMIN_TOKEN" and process.env.ADMIN_TOKEN
# are not reported. Add your own rules here.
RULES=(
  "AWS access key"            ""   "AKIA[0-9A-Z]{16}"                                                                        all
  "GitHub token"              ""   "gh[pousr]_[A-Za-z0-9]{36,}"                                                              all
  "GitHub fine-grained token" ""   "github_pat_[A-Za-z0-9_]{22,}"                                                             all
  "npm token"                 ""   "npm_[A-Za-z0-9]{36}"                                                                      all
  "Slack token"               ""   "xox[abprs]-[A-Za-z0-9-]{10,}"                                                             all
  "Google API key"            ""   "AIza[0-9A-Za-z_-]{35}"                                                                    all
  "JSON Web Token"            ""   "eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"                          all
  "Private key"               ""   "-----BEGIN [A-Z ]*PRIVATE KEY-----"                                                        all
  "Password in URL"           ""   "[a-zA-Z][a-zA-Z0-9+.-]*://[^/:@[:space:]]+:[^/@[:space:]]+@"                                  all
  "Hardcoded secret"          "-i" "(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|credential|private[_-]?key)[a-z0-9_]*[\"']?[[:space:]]*[:=][[:space:]]*[\"'][^\"'[:space:]$][^\"'[:space:]]{7,}[\"']" all
  "Unquoted secret"           "-i" "(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|credential|private[_-]?key)[a-z0-9_]*[[:space:]]*[:=][[:space:]]*[A-Za-z0-9/+_-]{16,}"                             all
  "Random string literal"     ""   "[\"'][A-Za-z0-9+/]{32,}={0,2}[\"']"                                                        code
)

# Each rule: "<name>" "<extended regex matched against the path of a file>". .env.example stays allowed.
NAME_RULES=(
  "Committed .env file"     "(^|/)\.env($|\.)"
  "Key or credential file"  "\.(pem|key|p12|pfx|jks|keystore|kdbx)$|(^|/)id_(rsa|dsa|ecdsa|ed25519)(\.|$)"
)

MAX_BLOBS=5000
MAX_COMMITS=1000

findings=0
report() { echo "FAIL  $1 at $2"; findings=$((findings + 1)); }

# All rules joined into one expression per flag set, so that a clean file costs a single grep instead of one per rule.
RX_CASE="" RX_NOCASE=""
for ((i = 0; i < ${#RULES[@]}; i += 4)); do
  if [ -z "${RULES[i + 1]}" ]; then RX_CASE+="(${RULES[i + 2]})|"; else RX_NOCASE+="(${RULES[i + 2]})|"; fi
done
RX_CASE="${RX_CASE%|}" RX_NOCASE="${RX_NOCASE%|}"

skip_rule() { # <where> <path>
  [ "$1" = code ] && case "$2" in
    package-lock.json | npm-shrinkwrap.json | */package-lock.json | */npm-shrinkwrap.json) return 0 ;;
  esac
  return 1
}

# scan_file <label> <file>: applies every rule to a text file and reports "<label>:<line>"
scan_file() {
  local i line name flags pattern
  # The per-rule loop only runs when the joined expression found something, except for files that skip rules.
  if ! skip_rule code "$1" && ! LC_ALL=C grep -a -q -E -e "$RX_CASE" "$2" && ! LC_ALL=C grep -a -q -i -E -e "$RX_NOCASE" "$2"; then
    return
  fi
  for ((i = 0; i < ${#RULES[@]}; i += 4)); do
    name="${RULES[i]}" flags="${RULES[i + 1]}" pattern="${RULES[i + 2]}"
    skip_rule "${RULES[i + 3]}" "$1" && continue
    # shellcheck disable=SC2086 # flags is intentionally unquoted: empty or a single option
    while IFS= read -r line; do report "$name" "$1:$line"; done \
      < <(LC_ALL=C grep -a -n -E $flags -e "$pattern" "$2" | cut -d: -f1)
  done
}

# scan_blob <object> <label>: copies one git object into a temporary file as plain text, nothing more
scan_blob() {
  local tmp
  tmp="$(mktemp)"
  if ! git cat-file blob "$1" | LC_ALL=C tr -d '\000' >"$tmp"; then report "Unreadable file" "$2"; fi
  scan_file "$2" "$tmp"
  rm -f "$tmp"
}

check_name() { # <path>
  local i
  case "$1" in *.env.example) return ;; esac
  for ((i = 0; i < ${#NAME_RULES[@]}; i += 2)); do
    grep -qE -e "${NAME_RULES[i + 1]}" <<<"$1" && report "${NAME_RULES[i]}" "$1"
  done
}

# scan_index: every tracked file, read from the index so the result matches the next commit
scan_index() {
  local entry meta sha path
  while IFS= read -r -d '' entry; do
    meta="${entry%%$'\t'*}" path="${entry#*$'\t'}"
    sha="${meta#* }" sha="${sha%% *}"
    check_name "$path"
    scan_blob "$sha" "$path"
  done < <(git ls-files -s -z)
}

# scan_range <base> <head>: every file version and commit message that base..head adds, read from git objects
scan_range() {
  local list msg line sha path count commit
  git rev-parse --verify --quiet "$1^{commit}" >/dev/null || { echo "::error::base $1 is not a commit" >&2; exit 2; }
  git rev-parse --verify --quiet "$2^{commit}" >/dev/null || { echo "::error::head $2 is not a commit" >&2; exit 2; }

  list="$(mktemp)"
  git rev-list --objects "$1..$2" | git cat-file --batch-check='%(objecttype) %(objectname) %(rest)' >"$list"
  # A name git cannot look up means the listing itself is broken: stop instead of skipping files.
  grep -q ' missing$' "$list" && report "Unreadable object" "in $1..$2"
  count="$(grep -c '^blob ' "$list")"
  if [ "$count" -gt "$MAX_BLOBS" ]; then
    report "Too many files to scan" "$count files in $1..$2"
  else
    while IFS= read -r line; do
      [ "${line:0:5}" = "blob " ] || continue
      sha="${line#blob }" sha="${sha%% *}" path="${line#blob "$sha" }"
      [ "$path" = "$line" ] && path=""
      check_name "$path"
      scan_blob "$sha" "$path"
    done <"$list"
  fi
  rm -f "$list"

  # A new name for a file that already existed, such as a copied key file, adds no new object.
  while IFS= read -r -d '' path; do check_name "$path"; done \
    < <(git diff --name-only --no-renames -z --diff-filter=AM "$1" "$2")

  count="$(git rev-list --count "$1..$2")"
  if [ "$count" -gt "$MAX_COMMITS" ]; then
    report "Too many commits to scan" "$count commits in $1..$2"
  else
    msg="$(mktemp)"
    while IFS= read -r commit; do
      git log -1 --format=%B "$commit" >"$msg"
      scan_file "commit message ${commit:0:7}" "$msg"
    done < <(git rev-list "$1..$2")
    rm -f "$msg"
  fi
}

case "${1:-}" in
  "")
    echo "== Scanning tracked files"
    scan_index
    ;;
  --history)
    base="${2:?--history needs a base commit}"
    echo "== Scanning tracked files"
    scan_index
    echo "== Scanning every file version and commit message of $base..HEAD"
    scan_range "$base" HEAD
    ;;
  --range)
    base="${2:?--range needs a base commit}"
    head="${3:?--range needs a head commit}"
    echo "== Scanning every file version and commit message of $base..$head"
    scan_range "$base" "$head"
    ;;
  *)
    echo "usage: scan-secrets.sh [--history BASE | --range BASE HEAD]" >&2
    exit 2
    ;;
esac

if [ "$findings" -gt 0 ]; then
  echo
  echo "$findings secret(s) found. Remove them from the code, store them as a GitHub Secret,"
  echo "and rotate (replace) every secret that was ever pushed: git history keeps the old value."
  exit 1
fi
echo "PASS  no secrets found"
