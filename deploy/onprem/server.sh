#!/bin/sh
# Runs Taintline for a team on this machine. Guide: ONPREM.md
set -eu
cd "$(dirname "$0")"
umask 077
SERVER_UID=$(id -u) SERVER_GID=$(id -g)
export SERVER_UID SERVER_GID
# what a new version replaces; your own changes belong in compose.override.yaml
FILES="compose.yaml Caddyfile server.sh env.example access.yaml.example SCOPE.yaml.example ONPREM.md ACCESS.md"

die() { echo "error: $*" >&2; exit 1; }
usage() {
  cat <<'U'
./server.sh init                 load the images and make the settings files to fill in
./server.sh check                check settings and certificate
./server.sh start | stop         start (or apply new settings), stop
./server.sh status | logs
./server.sh add FOLDER [NAME]    copy a run folder from this machine to the server
./server.sh run ...              any taintline test command; write results to /runs/NAME
./server.sh admin ...            any taintline history command: audit-log, slack, jira, runs
./server.sh backup FILE.tar.gz   the server keeps running
./server.sh restore FILE.tar.gz  only into an empty server
./server.sh upgrade FOLDER       back up, then switch to the version unpacked in FOLDER
U
}
setting() { sed -n "s/^$1=//p" .env | tail -n 1; }
tool() {   # tool SERVICE ARGS...: a one-off container, logged under your name
  service=$1; shift
  if [ -t 0 ] && [ -t 1 ]; then tty=; else tty=-T; fi
  docker compose run --rm $tty -e "LOGNAME=$(id -un)" "$service" "$@"
}

load() {   # the images of the bundle in folder $1, after checking all its files
  [ -f "$1/SHA256SUMS" ] && [ -f "$1/images.tar.gz" ] || die "$1 is not an unpacked Taintline bundle"
  if command -v sha256sum >/dev/null; then sum="sha256sum"; else sum="shasum -a 256"; fi
  (cd "$1" && $sum -c SHA256SUMS >/dev/null) || die "files in $1 don't match SHA256SUMS: copy the bundle again"
  docker load -i "$1/images.tar.gz"
}

check() {
  for f in .env access.yaml SCOPE.yaml certs/cert.pem certs/key.pem; do
    [ -f "$f" ] || die "$f is missing (./server.sh init makes the settings files; the certificate is yours to add)"
  done
  if grep -q 'CHANGE-ME\|example\.com' access.yaml; then die "access.yaml still has example values"; fi
  if grep -q 'CHANGE-ME' SCOPE.yaml; then die "SCOPE.yaml still has example values"; fi
  for f in .env certs/key.pem; do
    [ -z "$(find -L "$f" -perm +077 2>/dev/null || find -L "$f" -perm /077)" ] || die "others can read $f: chmod 600 $f"
  done
  chmod -R go+rX access.yaml SCOPE.yaml ca        # nothing secret in them, and the container reads them as another user
  host=$(sed -n 's|^url:[[:space:]]*["'\'']*https://\([^:/"'\''[:space:]#]*\).*|\1|p' access.yaml)
  [ -n "$host" ] || die "access.yaml: url must start with https://"
  openssl x509 -in certs/cert.pem -noout -checkend 0 >/dev/null || die "certs/cert.pem has expired"
  openssl x509 -in certs/cert.pem -noout -checkend 2592000 >/dev/null || echo "WARNING: certs/cert.pem expires within 30 days" >&2
  # browsers go by the certificate's list of names only, and macOS has no -checkhost
  names=$(openssl x509 -in certs/cert.pem -noout -text | grep -A1 'Subject Alternative Name' | tail -n 1 | tr -d ' ' | tr ',' '\n')
  printf '%s\n' "$names" | grep -qixF -e "DNS:$host" -e "DNS:*.${host#*.}" -e "IPAddress:$host" \
    || die "certs/cert.pem is not for $host"
  [ "$(openssl x509 -in certs/cert.pem -noout -pubkey)" = "$(openssl pkey -in certs/key.pem -pubout)" ] \
    || die "certs/key.pem doesn't belong to certs/cert.pem"
  for i in TAINTLINE_IMAGE PROXY_IMAGE; do
    docker image inspect "$(setting $i)" >/dev/null 2>&1 || die "image $(setting $i) isn't loaded: ./server.sh init"
  done
  echo "settings and certificate look right for https://$host"
}

# force-recreate: both read their files only at the start, so this is also how new settings are applied
start() {
  check
  if ! docker compose up -d --force-recreate --wait --wait-timeout 120; then
    docker compose logs --tail 30 >&2
    die "it didn't start; the reason should be in the lines above"
  fi
  echo "running: $(sed -n 's/^url:[[:space:]]*//p' access.yaml)"
}

backup() {
  [ -n "${1:-}" ] || die "name the file to write, e.g. backup-$(date +%Y-%m-%d).tar.gz"
  [ ! -e "$1" ] || die "$1 already exists"
  if ! tool admin backup --runs /runs --out - </dev/null >"$1.part"; then rm -f "$1.part"; die "no backup made"; fi
  mv "$1.part" "$1"
  echo "saved $1"
}

cmd=${1:-help}
[ $# -eq 0 ] || shift
case $cmd in
  init)
    if [ -f .env ]; then die "already set up here. To change version: ./server.sh upgrade FOLDER"; fi
    load .
    mkdir -p certs ca
    for f in access.yaml SCOPE.yaml; do [ -f $f ] || cp $f.example $f; done
    cp env.example .env
    echo "now fill in access.yaml, SCOPE.yaml and .env, add certs/cert.pem and certs/key.pem, then ./server.sh start" ;;
  check) check ;;
  start) start ;;
  stop) docker compose stop ;;
  status) docker compose ps ;;
  logs) docker compose logs --tail 100 "$@" ;;
  add)
    [ -f "${1:-}/results.json" ] || die "give a run folder (one with a results.json)"
    dir=$(cd "$1" && pwd)
    name=${2:-$(basename "$dir")}
    case $name in *[!A-Za-z0-9._-]* | .* | -*) die "give it a name of letters, digits, dot, dash and underscore: ./server.sh add FOLDER NAME" ;; esac
    # unpacked under a hidden name first, so the server never lists half a run
    # shellcheck disable=SC2016
    COPYFILE_DISABLE=1 tar --no-xattrs -C "$dir" -cf - . | docker compose run --rm -T --entrypoint sh admin -c '
      set -eu
      [ ! -e "/runs/$1" ] || { echo "error: the server already has a run named $1" >&2; exit 1; }
      t=$(mktemp -d /tmp/add.XXXXXX); rmdir "$t"; t=/runs/.add-$(basename "$t"); mkdir "$t"
      trap "rm -rf \"$t\"" EXIT
      tar -C "$t" --no-same-permissions -xf -
      mv "$t" "/runs/$1"' sh "$name"
    echo "added $name" ;;
  run) tool cli "$@" ;;
  admin) tool admin "$@" ;;
  backup) backup "$@" ;;
  restore)
    [ -f "${1:-}" ] || die "give the backup file"
    [ -z "$(docker compose ps -q web)" ] || die "stop the server first: docker compose down (keeps the data)"
    tool admin restore - --runs /runs <"$1" ;;
  upgrade)
    new=${1:-}
    [ -n "$new" ] || die "give the folder where you unpacked the new bundle"
    [ -f .env ] || die "not set up here yet: ./server.sh init"
    [ ! "$new" -ef . ] || die "unpack the new version into a folder of its own"
    load "$new"
    saved=before-upgrade-$(date +%Y%m%d-%H%M%S)
    backup "$saved.tar.gz"
    mkdir "$saved"
    cp .env "$saved/"
    for f in $FILES; do
      [ ! -f "$f" ] || cp -p "$f" "$saved/"
      cp -p "$new/$f" "$f.new"
      mv "$f.new" "$f"                    # a new file, so the running script isn't changed under itself
    done
    { grep -v '^TAINTLINE_IMAGE=\|^PROXY_IMAGE=' .env; grep '^TAINTLINE_IMAGE=\|^PROXY_IMAGE=' "$new/env.example"; } >.env.new
    mv .env.new .env
    if ./server.sh start; then
      echo "upgraded to $(setting TAINTLINE_IMAGE). Your files and data from before: $saved and $saved.tar.gz"
    else
      die "the new version didn't start. To go back: cp $saved/* $saved/.env . && ./server.sh start"
    fi
    exit ;;
  help | -h | --help) usage ;;
  *) usage >&2; exit 2 ;;
esac
