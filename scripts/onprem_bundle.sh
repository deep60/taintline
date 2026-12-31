#!/bin/sh
# Everything an on-prem install needs, in one file that works without internet:
#   scripts/onprem_bundle.sh dist linux/amd64
# Needs Docker, and internet for the base images. The guide is docs/ONPREM.md.
set -eu
cd "$(dirname "$0")/.."
out=${1:?usage: scripts/onprem_bundle.sh OUT_DIR [linux/amd64|linux/arm64]}
platform=${2:-linux/$(docker version --format '{{.Server.Arch}}')}
version=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' src/taintline/__init__.py)
# a build that isn't exactly the release says so in its name
if [ "$(git tag --points-at HEAD 2>/dev/null | grep -cx "v$version")" = 0 ] || [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  version=$version-$(git rev-parse --short HEAD)
  [ -z "$(git status --porcelain --untracked-files=no)" ] || version=$version-changed
fi
proxy=$(sed -n 's/^PROXY_IMAGE=//p' deploy/onprem/env.example)
name=taintline-server-$version-${platform#linux/}
[ ! -e "$out/$name.tar" ] || { echo "error: $out/$name.tar already exists" >&2; exit 1; }
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
dir=$work/$name
mkdir "$dir"

docker build --platform "$platform" -t "taintline:$version" .
docker pull --platform "$platform" "$proxy"
docker save --platform "$platform" "taintline:$version" "$proxy" | gzip >"$dir/images.tar.gz"
# by name: a copy that is set up here may also hold real settings and a certificate
for f in compose.yaml Caddyfile server.sh access.yaml.example SCOPE.yaml.example; do cp "deploy/onprem/$f" "$dir/"; done
cp docs/ONPREM.md docs/ACCESS.md LICENSE "$dir/"
sed "s/@VERSION@/$version/" deploy/onprem/env.example >"$dir/env.example"
if command -v sha256sum >/dev/null; then sum="sha256sum"; else sum="shasum -a 256"; fi
(cd "$dir" && $sum -- * >"$work/SHA256SUMS" && mv "$work/SHA256SUMS" .)
COPYFILE_DISABLE=1 tar -C "$work" -cf "$out/$name.tar" "$name"
(cd "$out" && $sum "$name.tar" | tee "$name.tar.sha256")
