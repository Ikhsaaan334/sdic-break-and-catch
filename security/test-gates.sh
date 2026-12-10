#!/usr/bin/env bash
# Self-test for the security scripts. The pipeline runs it before every scan, so a pull request that
# switches a rule off turns the check red instead of green.
# It proves two things: every rule of the secret scanner still fires, and the scanner leaves legitimate
# files alone. The fake values are generated at run time inside a temporary repository, so nothing that
# looks like a secret is ever stored in this repository.
#
#   bash security/test-gates.sh
set -uo pipefail

SCANNER="$(cd "$(dirname "$0")" && pwd)/scan-secrets.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cases=0
failures=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1: $2"; failures=$((failures + 1)); }
rand() { od -An -N64 -tx1 /dev/urandom | tr -d ' \n'; }

H="$(rand)"                         # 128 random hex characters
V_AWS="AKIA${H^^}"
V_GH="ghp_$H"
V_PAT="github_pat_$H"
V_NPM="npm_$H"
V_SLACK="xoxb-$H-1234567890"
V_GOOGLE="AIza${H:0:35}"
V_JWT="eyJ$H.eyJ$H.$H"
V_PRIV="-----BEGIN RSA ""PRIVATE KEY-----"
COLON=":" SLASHES="://"
V_URL="postgres${SLASHES}user${COLON}$H@db.example/app"

put() { mkdir -p "$REPO/$(dirname "$1")"; printf '%s\n' "$2" >"$REPO/$1"; }
commit() { git -C "$REPO" add -A; git -C "$REPO" commit -qm "$1"; }

# new_repo <dir>: a small repository that has nothing to find, including the files that must stay allowed
new_repo() {
  REPO="$1"
  git init -q -b main "$REPO"
  git -C "$REPO" config user.name tester
  git -C "$REPO" config user.email tester@example.invalid
  git -C "$REPO" config core.autocrlf false
  mkdir -p "$REPO/security"
  cp "$SCANNER" "$REPO/security/scan-secrets.sh"
  put src/config.js "module.exports = { adminToken: process.env.ADMIN_TOKEN || '' };"
  put src/app.test.js "const app = createApp({ adminToken: TOKEN });"
  put .github/workflows/ci.yml "jobs:
    build:
      steps:
        - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        - run: 'echo \"\$TEST_TOKEN\"'
          env:
            ADMIN_TOKEN: \${{ secrets.ADMIN_TOKEN }}"
  put Dockerfile "FROM node:24-alpine@sha256:$H"
  put package-lock.json "{
  \"packages\": { \"node_modules/example\": { \"version\": \"1.0.0\", \"integrity\": \"sha512-$H$H\" } }
}"
  put .env.example "ADMIN_TOKEN="
  put README.md "docker run -e ADMIN_TOKEN=local-dev-only blog-api:local"
  commit "clean base"
}

# run <expected exit code> <name> [scanner arguments]: runs the scanner in $REPO, output in $WORK/out
run() {
  local expected="$1" name="$2" status=0
  shift 2
  cases=$((cases + 1))
  run_ok=1
  (cd "$REPO" && bash "$SCANNER" "$@") >"$WORK/out" 2>&1 || status=$?
  if [ "$status" = "$expected" ]; then pass "$name"; else fail "$name" "exit $status, expected $expected"; cat "$WORK/out"; run_ok=0; fi
}
found() { # <rule>: the last run reported this rule
  cases=$((cases + 1))
  if grep -q "^FAIL  $1 at " "$WORK/out"; then pass "reported: $1"; else fail "reported: $1" "missing from the scanner output"; fi
}
absent() { # <rule>: the last run passed and did not report this rule
  cases=$((cases + 1))
  if [ "$run_ok" != 1 ]; then
    fail "allowed: $1" "the scanner did not pass"
  elif grep -q "^FAIL  $1 at " "$WORK/out"; then
    fail "allowed: $1" "the scanner reported it"; sed -n "s/^FAIL  $1 at //p" "$WORK/out"
  else
    pass "allowed: $1"
  fi
}

echo "== A clean repository"
new_repo "$WORK/clean"
run 0 "a clean repository passes"
absent "Hardcoded secret"; absent "Unquoted secret"; absent "Random string literal"; absent "Committed .env file"

echo "== Every content rule"
new_repo "$WORK/rules"
put src/aws.js "const id = \"$V_AWS\";"
put docs/notes.md "token for the bot: $V_GH"
put src/pat.js "const p = \"$V_PAT\";"
put src/npm.js "// $V_NPM"
put src/slack.js "// $V_SLACK"
put src/google.js "const g = \"$V_GOOGLE\";"
put src/jwt.js "const j = \"$V_JWT\";"
put certs/ca.txt "$V_PRIV"
put src/db.js "const url = \"$V_URL\";"
put src/quoted.js "db_password = \"$H\";"
put config/app.yaml "client_secret: $H"
put src/random.js "const blob = \"$H\";"
put .env.production "ADMIN_TOKEN=$H"
put certs/server.key "not a real key"
git -C "$REPO" add -A
run 1 "staged secrets fail the scan"
found "AWS access key"; found "GitHub token"; found "GitHub fine-grained token"; found "npm token"
found "Slack token"; found "Google API key"; found "JSON Web Token"; found "Private key"
found "Password in URL"; found "Hardcoded secret"; found "Unquoted secret"; found "Random string literal"
found "Committed .env file"; found "Key or credential file"
cases=$((cases + 1))
if grep -q -F "$H" "$WORK/out"; then fail "findings never print the value" "a value is in the output"; else pass "findings never print the value"; fi

echo "== Secrets hidden in binary and UTF-16 files"
new_repo "$WORK/binary"
printf '\0\0\0' >"$REPO/src/asset.bin"
printf 'password = "%s"\n' "$H" >>"$REPO/src/asset.bin"
: >"$REPO/src/strings.txt"
for ((i = 0; i < ${#V_JWT}; i++)); do printf '%s\0' "${V_JWT:i:1}" >>"$REPO/src/strings.txt"; done
put id_ed25519 "not a key"
git -C "$REPO" add -A
run 1 "binary and UTF-16 files are scanned as text"
found "Hardcoded secret"; found "JSON Web Token"; found "Key or credential file"

echo "== Commits of a range"
new_repo "$WORK/history"
base="$(git -C "$REPO" rev-parse HEAD)"
put src/leak.js "const t = \"$V_GH\";"
commit "add"
rm "$REPO/src/leak.js"
commit "remove $V_NPM"
head="$(git -C "$REPO" rev-parse HEAD)"
run 0 "a file deleted before the scan is invisible to the default mode"
run 1 "every commit of a range is scanned (--history)" --history "$base"
found "GitHub token"; found "npm token"

git -C "$REPO" checkout -q "$base"
run 1 "every commit of a range is scanned (--range)" --range "$base" "$head"
found "GitHub token"; found "npm token"
cases=$((cases + 1))
if [ -e "$REPO/src/leak.js" ]; then fail "range mode checks nothing out" "src/leak.js appeared in the working tree"; else pass "range mode checks nothing out"; fi

echo "== A clean change"
new_repo "$WORK/clean-change"
base="$(git -C "$REPO" rev-parse HEAD)"
put src/feature.js "module.exports = 1;"
commit "clean change"
run 0 "a clean change passes the range scan" --history "$base"

echo "== A file that only gets a new name"
base="$(git -C "$REPO" rev-parse HEAD)"
git -C "$REPO" mv README.md backup.key
commit "rename"
head="$(git -C "$REPO" rev-parse HEAD)"
git -C "$REPO" checkout -q "$base"
run 1 "a key file copied from an existing blob is found by its new name" --range "$base" "$head"
found "Key or credential file"

echo
if [ "$failures" -gt 0 ]; then
  echo "$failures of $cases self-test(s) failed"
  exit 1
fi
echo "$cases self-tests passed"
