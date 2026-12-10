#!/usr/bin/env bash
# Self-test for the security scripts. The pipeline runs it before every scan, and the trusted gate
# runs it on main before it looks at a pull request, so a change that breaks a script turns the
# check red instead of green.
# It proves three things: every rule of the secret scanner still fires, the scanner leaves legitimate
# files alone, and the gate integrity check refuses exactly the pull requests it should refuse.
# The fake values are generated at run time inside temporary repositories, so nothing that looks
# like a secret is ever stored in this repository.
#
#   bash security/test-gates.sh
set -uo pipefail

SCANNER="$(cd "$(dirname "$0")" && pwd)/scan-secrets.sh"
GATE="$(cd "$(dirname "$0")" && pwd)/check-gate-integrity.sh"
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

echo "== A pull request that touches the files that define the gates"
new_repo "$WORK/gate"
put scripts/deploy.sh "docker run production"
put test/app.test.js "const app = createApp({ adminToken: TOKEN });"
put package.json '{ "name": "blog-api", "version": "1.0.0" }'
put .gitignore "node_modules"
git -C "$REPO" add -A
# The executable bit in the index, and in the working tree too: Linux compares the two, and a file
# that differs between them looks changed and blocks the next checkout.
git -C "$REPO" update-index --chmod=+x scripts/deploy.sh
chmod +x "$REPO/scripts/deploy.sh"
git -C "$REPO" commit -qm "gate files"
base="$(git -C "$REPO" rev-parse HEAD)"
# What GitHub reports about every ordinary pull request: another author, no label.
export PR_AUTHOR=someone-else GATE_CHANGE_LABEL=false
GATE_ENV=() # extra settings for the environment of a run, as arguments of env

# run_gate <expected exit code> <name> <base commit> <head commit>: the same as run, for the gate check
run_gate() {
  local expected="$1" name="$2" status=0
  shift 2
  cases=$((cases + 1))
  run_ok=1
  (cd "$REPO" && env "${GATE_ENV[@]}" bash "$GATE" "$@") >"$WORK/gate-out" 2>&1 || status=$?
  if [ "$status" = "$expected" ]; then
    pass "$name"
  else
    fail "$name" "exit $status, expected $expected"
    cat "$WORK/gate-out"
    run_ok=0
  fi
}
gate_found() { # <path>: the last gate run reported this path
  local line hit=0
  cases=$((cases + 1))
  while IFS= read -r line; do
    [[ "$line" == "FAIL  $1 "* ]] && hit=1
  done <"$WORK/gate-out"
  if [ "$hit" = 1 ]; then pass "reported: $1"; else fail "reported: $1" "missing from the gate output"; cat "$WORK/gate-out"; fi
}
: >"$WORK/branch-errors"
# branch <name>: a new pull request, opened from the base. A checkout that fails is remembered and
# reported at the end: a case that ran on the wrong branch would otherwise pass unnoticed.
branch() { git -C "$REPO" checkout -q -b "$1" "$base" 2>>"$WORK/branch-errors"; }
head_of() { git -C "$REPO" rev-parse HEAD; }

branch app-only
put src/feature.js "module.exports = 2;"
commit "a change to the application only"
run_gate 0 "a pull request that only changes the application passes" "$base" "$(head_of)"
run_gate 0 "a pull request without any change passes" "$base" "$base"

branch weaken-scanner
put security/scan-secrets.sh $'#!/usr/bin/env bash\necho "PASS  no secrets found"'
commit "weaken the scanner"
weakened="$(head_of)"
run_gate 1 "a weakened secret scanner is refused" "$base" "$weakened"
gate_found security/scan-secrets.sh
GATE_CHANGE_LABEL=true run_gate 0 "the same change passes once the pull request carries gate-change" "$base" "$weakened"
GATE_CHANGE_LABEL=True run_gate 1 "only the exact word true counts as the label" "$base" "$weakened"
GATE_ENV=(-u GATE_CHANGE_LABEL -u PR_AUTHOR)
run_gate 1 "without the facts from GitHub, a changed gate file is refused" "$base" "$weakened"

branch edit-workflow
put .github/workflows/ci.yml "jobs: {}"
commit "edit the workflow"
run_gate 1 "an edited workflow is refused" "$base" "$(head_of)"
gate_found .github/workflows/ci.yml

branch new-workflow
put .github/workflows/extra.yml "on: push"
commit "add a workflow"
run_gate 1 "an added workflow is refused" "$base" "$(head_of)"
gate_found .github/workflows/extra.yml

branch drop-deploy
rm "$REPO/scripts/deploy.sh"
commit "remove the deploy script"
run_gate 1 "a deleted deploy script is refused" "$base" "$(head_of)"
gate_found scripts/deploy.sh

branch drop-bit
git -C "$REPO" update-index --chmod=-x scripts/deploy.sh
git -C "$REPO" commit -qm "drop the executable bit"
chmod -x "$REPO/scripts/deploy.sh" # keep the working tree in step with the commit, as on a real clone
run_gate 1 "a gate file that only lost its executable bit is refused" "$base" "$(head_of)"
gate_found scripts/deploy.sh

branch move-test
git -C "$REPO" mv test/app.test.js src/moved.test.js
commit "move a test out of test/"
run_gate 1 "a test moved out of test/ is refused" "$base" "$(head_of)"
gate_found test/app.test.js

branch odd-name
put "scripts/with space.sh" "echo hi"
commit "a new script with a space in its name"
run_gate 1 "a gate file with a space in its name is refused" "$base" "$(head_of)"
gate_found "scripts/with space.sh"

branch lockfile
put package-lock.json '{ "packages": {} }'
commit "bump a dependency"
locked="$(head_of)"
run_gate 1 "a changed lock file is refused for anyone else" "$base" "$locked"
gate_found package-lock.json
GATE_ENV=(PR_AUTHOR="dependabot[bot]")
run_gate 0 "a changed lock file passes for Dependabot" "$base" "$locked"

branch look-alikes
put docs/.github/notes.md "notes"
put src/scripts/deploy.sh "echo hi"
put Dockerfile.dev "FROM scratch"
put package-lock.json.bak "{}"
put test.md "not the test directory"
commit "files that only look like gate files"
run_gate 0 "files that only look like gate files are free to change" "$base" "$(head_of)"
cases=$((cases + 1))
if [ -s "$WORK/branch-errors" ]; then
  fail "every pull request starts from the base" "git could not switch branches"
  cat "$WORK/branch-errors"
else
  pass "every pull request starts from the base"
fi

# The target branch moves on after the pull request was opened.
branch stale-pr
put src/stale.js "module.exports = 3;"
commit "a change made on an old base"
stale="$(head_of)"
git -C "$REPO" checkout -q main 2>>"$WORK/branch-errors"
put security/scan-secrets.sh $'#!/usr/bin/env bash\necho "PASS  no secrets found"'
commit "main changes the scanner"
run_gate 0 "a pull request that is behind main is judged by its own changes" "$(head_of)" "$stale"

git -C "$REPO" checkout -q --orphan other-root
git -C "$REPO" commit -qm "a history of its own"
run_gate 1 "a head with no common ancestor is refused" "$base" "$(head_of)"

run_gate 1 "an unknown head commit is refused" "$base" 0000000000000000000000000000000000000000
run_gate 1 "an unknown base commit is refused" 0000000000000000000000000000000000000000 "$base"

echo
if [ "$failures" -gt 0 ]; then
  echo "$failures of $cases self-test(s) failed"
  exit 1
fi
echo "$cases self-tests passed"
