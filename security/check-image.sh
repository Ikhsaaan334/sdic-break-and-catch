#!/usr/bin/env bash
# Container image check built from docker + standard shell tools only (no third-party scanner).
#
#   bash security/check-image.sh <image> [Dockerfile]
#
# Fails when:
#   1. a FROM line uses no tag or the "latest" tag (the build is not reproducible),
#   2. the image runs as root,
#   3. the operating system inside the image is past its end of life (no more security fixes),
#      or the image does not tell which operating system it uses,
#   4. the Node.js runtime inside the image is past its end of life.
# End-of-life dates live in security/eol-data.txt.
set -uo pipefail

IMAGE="${1:?usage: check-image.sh <image> [Dockerfile]}"
DOCKERFILE="${2:-Dockerfile}"
EOL_DATA="$(dirname "$0")/eol-data.txt"
TODAY="$(date -u +%F)"
errors=0

pass() { echo "PASS  $*"; }
warn() { echo "WARN  $*"; }
fail() { echo "FAIL  $*"; errors=$((errors + 1)); }

lower() { tr '[:upper:]' '[:lower:]' <<<"$1"; }

eol_check() { # <kind> <version> <label>
  local eol
  eol="$(awk -v k="$1" -v v="$2" '$1 == k && $2 == v { print $3 }' "$EOL_DATA")"
  if [ -z "$eol" ]; then
    warn "$3: $1 $2 is not listed in $EOL_DATA, add its end-of-life date"
  elif [[ ! "$eol" > "$TODAY" ]]; then
    fail "$3: $1 $2 reached end of life on $eol and no longer gets security fixes"
  else
    pass "$3: $1 $2 is supported until $eol"
  fi
}

echo "== 1. Base image tags in $DOCKERFILE"
stages=" "
while read -r line; do
  # FROM [--platform=...] <image> [AS <stage>]
  read -ra words <<<"$line"
  ref="" stage=""
  for ((i = 1; i < ${#words[@]}; i++)); do
    w="${words[i]}"
    [[ "$w" == --* ]] && continue
    if [ -z "$ref" ]; then ref="$w"; elif [ "$(lower "$w")" = "as" ]; then stage="$(lower "${words[i + 1]}")"; break; fi
  done
  if [[ "$stages" == *" $(lower "$ref") "* || "$ref" == "scratch" ]]; then
    : # an earlier build stage or an empty image, nothing to pin
  elif [[ "$ref" == *@sha256:* ]]; then
    pass "FROM $ref is pinned by digest"
  else
    name="${ref##*/}"
    tag=""
    [[ "$name" == *:* ]] && tag="${name##*:}"
    if [ -z "$tag" ] || [ "$tag" = "latest" ]; then
      fail "FROM $ref uses ${tag:-no tag}, pin an explicit version such as node:24-alpine"
    else
      pass "FROM $ref uses tag $tag"
    fi
  fi
  [ -n "$stage" ] && stages+="$stage "
done < <(grep -iE '^[[:space:]]*FROM[[:space:]]' "$DOCKERFILE")

echo "== 2. User the container runs as"
user="$(docker image inspect --format '{{.Config.User}}' "$IMAGE")"
case "$user" in
  "" | root | 0 | 0:* | root:*) fail "image runs as root, add a non-root USER (the node images ship a user named node)" ;;
  *) pass "image runs as user '$user'" ;;
esac

echo "== 3. Operating system inside the image"
cid="$(docker create "$IMAGE")"
# /etc/os-release is usually a symlink to /usr/lib/os-release. Some Docker versions cannot copy
# through that link, so the real file is read as well before the image is given up on.
os_release="$(docker cp -L "$cid:/etc/os-release" - 2>/dev/null | tar -xO 2>/dev/null)"
[ -n "$os_release" ] || os_release="$(docker cp -L "$cid:/usr/lib/os-release" - 2>/dev/null | tar -xO 2>/dev/null)"
docker rm "$cid" >/dev/null
if [ -z "$os_release" ]; then
  fail "no /etc/os-release or /usr/lib/os-release in the image, cannot tell whether its operating system is still supported"
else
  os_id="$(sed -n 's/^ID=//p' <<<"$os_release" | tr -d '"')"
  os_version="$(sed -n 's/^VERSION_ID=//p' <<<"$os_release" | tr -d '"')"
  [ "$os_id" = "alpine" ] && os_version="$(cut -d. -f1,2 <<<"$os_version")"
  eol_check "$os_id" "$os_version" "operating system"
fi

echo "== 4. Node.js runtime inside the image"
node_version="$(docker image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$IMAGE" |
  sed -n 's/^NODE_VERSION=//p')"
if [ -z "$node_version" ]; then
  warn "NODE_VERSION is not set in the image, cannot tell which Node.js it uses"
else
  eol_check node "${node_version%%.*}" "Node.js $node_version"
fi

echo
if [ "$errors" -gt 0 ]; then
  echo "$errors image problem(s) found"
  exit 1
fi
echo "Image check passed"
