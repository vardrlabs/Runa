#!/usr/bin/env bash
#
# Tests for the deploy scripts, with no box and no network:
#
#   bash scripts/test-deploy.sh
#
# The first half runs the functions of oracle-box.sh on a scratch directory
# laid out like the box, with systemctl, curl and journalctl replaced. The
# second runs the whole of deploy-oracle.sh with ssh and the rest replaced, to
# see what it makes of the answers it gets.

set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT

FAILED=0
check() { # what, then a command
  local what=$1; shift
  if "$@"; then echo "ok    $what"; else echo "FAIL  $what"; FAILED=1; fi
}
not() { ! "$@"; }
has() { grep -qF -- "$2" "$1"; }

# ── The box ──────────────────────────────────────────────────────────────
export APP=$T/opt/runa BIN=$T/bin/runa-server UNIT=$T/unit/runa.service
export ENV_FILE=$T/etc/runa.env ONION_HOSTNAME=$T/tor/hostname
export AWAIT_SECS=1 PAGE_RETRY_SECS=0 ONION_POLL_SECS=0
mkdir -p "$T/opt" "$T/bin" "$T/unit" "$T/etc" "$T/tor"
# shellcheck source=scripts/oracle-box.sh
source "$REPO/scripts/oracle-box.sh"

sudo() { "$@"; }
sleep() { :; }
systemctl() {
  echo "$*" >> "$T/systemctl"
  case "$*" in
    "restart runa")
      # The installed binary is a text file naming its build. A broken one
      # starts nothing.
      ls "$APP/dist/assets" > "$T/served-at-restart"
      if grep -q broken "$BIN"; then rm -f "$T/running"; else cp "$BIN" "$T/running"; fi ;;
    "is-active --quiet tor@default") [ -f "$T/tor/active" ] ;;
    "restart tor@default") touch "$T/tor/active"; echo x.onion > "$ONION_HOSTNAME" ;;
    "show -p InvocationID --value tor@default") cat "$T/tor/id" 2>/dev/null || true ;;
  esac
}
curl() {
  if [ -f "$T/running" ]; then
    read -r c b < "$T/running"
    echo "{\"bundle_sha256\":\"$b\",\"commit\":\"$c\",\"now\":1,\"server_started\":1}"
  else
    return 7
  fi
}
journalctl() { if [ -f "$T/journal" ]; then cat "$T/journal"; else echo "no journal" >&2; return 1; fi; }

# A bundle of build $1 whose hashed files are named after it, plus one file
# that never changes, and the binary that goes with it.
make_build() {
  rm -rf "$T/build" && mkdir -p "$T/build/dist/assets"
  echo "shell $1" > "$T/build/dist/index.html"
  echo "chunk $1" > "$T/build/dist/assets/main-$1.js"
  echo "same everywhere" > "$T/build/dist/assets/font.woff2"
  tar -czf "$T/$1.tar.gz" -C "$T/build" dist
  echo "$1 bundle-$1${2:+ $2}" > "$T/$1.bin"
}
# What the install step does, in its order.
deploy() {
  keep_previous "$1 bundle-$1" && stage_bundle "$T/$1.tar.gz" "$1 bundle-$1" \
    && echo "unit of $1" > "$UNIT" && swap_and_restart "$T/$1.bin" && await_build "$1 bundle-$1"
}
installed() { [ "$(cut -d' ' -f1 "$BIN")" = "$1" ] && has "$APP/dist/index.html" "shell $1" && has "$UNIT" "unit of $1"; }
kept() { [ "$(cut -d' ' -f1 "$PREV/runa-server")" = "$1" ] && has "$PREV/dist/index.html" "shell $1" && has "$PREV/runa.service" "unit of $1"; }
serves() { [ -f "$APP/dist/assets/main-$1.js" ]; }

for b in a b c d; do make_build "$b"; done
make_build x broken

echo "── keeping and going back ──"
echo "RUNA_BIND=127.0.0.1:3000" > "$ENV_FILE"

deploy a > "$T/out"
check "a first deploy has nothing to keep" has "$T/out" "nothing to keep"
check "and installs its build" installed a

# Make it look like an install by a release that wrote no lists: this is what
# the first use, over 0.5.6, meets, an old bare /opt/runa.previous included.
rm -f "$APP/FILES" "$APP/BUILD"
mkdir -p "$PREV/dist/assets" && echo old > "$PREV/dist/assets/main-older.js"

deploy b > "$T/out"
check "the second is installed" installed b
check "the first is kept whole" kept a
check "with its commit, asked of the server while it ran" has "$PREV/BUILD" "a bundle-a"
check "the first build's hashed files are still served" serves a
check "and were there when the restart began" has "$T/served-at-restart" main-a.js
check "its shell is not" has "$APP/dist/index.html" "shell b"
check "files from two builds back are not served" not serves older
check "no half-done copy is left" not ls "$APP.old" "$STAGED" "$PREV.new" 2>/dev/null

deploy b > "$T/out"
check "deploying the same build again keeps the one before it" kept a
check "and goes on serving that one's files" serves a

deploy c > /dev/null
check "a third build drops the first one's files" not serves a
check "and serves the second's" serves b
check "and keeps the second" kept b
check "whose copy holds only its own files" not test -e "$PREV/dist/assets/main-a.js"

rollback_previous > "$T/out"
check "a rollback puts binary, bundle and unit back" installed b
check "restarts the service on them" has "$T/running" "b bundle-b"
check "keeps the left version's files for its open pages" serves c
rollback_previous > /dev/null
check "a second rollback changes nothing" installed b
check "and still serves them" serves c
deploy c > /dev/null
check "going forward again works" installed c
check "and can still go back" kept b

echo "── a build that does not come up ──"
if (deploy x) > "$T/out" 2>&1; then R=0; else R=1; fi
check "fails the deploy" test "$R" = 1
check "with the last good build kept" kept c
if (deploy x) > "$T/out" 2>&1; then R=0; else R=1; fi
check "trying it again does not lose that copy" kept c
if (make_build y broken; deploy y) > "$T/out" 2>&1; then R=0; else R=1; fi
check "nor does another broken build" kept c
rollback_previous > /dev/null
check "and the rollback brings it back" installed c
deploy d > /dev/null
check "after which a good build deploys" installed d
check "and keeps the good one before it" kept c

touch "$PREV/PENDING"
deploy a > /dev/null
check "a deploy that worked but lost its connection counts as working" kept d

echo "── files macOS's tar adds ──"
# A build that was packed on a Mac, as every deploy up to 0.5.6 was, over one
# that lists such files as its own. Linux's tar knows nothing special about
# them, and on macOS this makes tar behave the same.
if command tar --no-mac-metadata -cf /dev/null -C "$T/build" dist 2>/dev/null; then
  tar() { command tar --no-mac-metadata "$@"; }
fi
make_build e
echo mac > "$T/build/dist/assets/._main-e.js"; echo mac > "$T/build/dist/._index.html"
tar -cf - -C "$T/build" dist | gzip > "$T/e.tar.gz"
echo mac > "$APP/dist/assets/._main-a.js"; echo dist/assets/._main-a.js >> "$APP/FILES"
rm -f "$PREV/FOR" "$PREV/PENDING"
strays() { find "$1" -name '._*' | grep -q .; }
deploy e > /dev/null
check "a build packed on a Mac is installed" installed e
check "without them" not strays "$APP/dist"
check "nor does its list name any" not grep -q '/\._' "$APP/FILES"
check "the earlier build's are not carried over" serves a
check "or kept for a rollback" not strays "$PREV"
rm -f "$APP/FILES"; echo mac > "$APP/dist/assets/._main-e.js"
rollback_previous > /dev/null
check "a rollback brings none back" not strays "$APP"
check "and still serves the left version's files" serves e
unset -f tar

rm "$PREV/runa-server"
if (rollback_previous) > "$T/out" 2>&1; then R=0; else R=1; fi
check "an incomplete copy is refused" test "$R" = 1
check "before anything is touched" installed a

echo "── tor ──"
tor_did() { : > "$T/systemctl"; tor_apply "$1" > /dev/null; grep -E '^(restart|reload)' "$T/systemctl" || true; }
rm -f "$T/tor/active" "$ONION_HOSTNAME"
check "a stopped tor is started" test "$(tor_did 1)" = "restart tor@default"
check "an unchanged configuration leaves tor alone" test -z "$(tor_did 0)"
check "a changed one is reloaded, not restarted" test "$(tor_did 1)" = "reload tor@default"
rm -f "$ONION_HOSTNAME"
check "a restart is the fallback when no address appears" test "$(tor_did 1 | tail -1)" = "restart tor@default"

echo "RUNA_ONION_BIND=127.0.0.1:3080" >> "$ENV_FILE"
echo id1 > "$T/tor/id"
check "nothing is waited for when tor kept running" test -z "$(let_onion_visitors_back id1)"
echo id2 > "$T/tor/id"
let_onion_visitors_back id1 > "$T/out"
check "an upgrade that restarted tor is waited out" has "$T/out" "it answers again"
check "a first install of tor is not" test -z "$(let_onion_visitors_back "")"

ss() { echo "$*" > "$T/ss"; printf 'a\nb\n'; }
check "onion connections are counted with the others" test "$(open_connections)" = 2
check "on both ports" has "$T/ss" "( sport = :3000 or sport = :3080 )"

echo "── Caddy's log ──"
line() { echo "{\"logger\":\"http.log.access\",\"request\":{\"remote_ip\":\"192.0.2.1\",\"host\":\"$1\"}}"; }
: > "$T/journal"
check "an empty log is 0, on one line" test "$(address_lines runa.example.com)" = 0
line other.example.com > "$T/journal"
check "another site's lines are not counted" test "$(address_lines runa.example.com)" = 0
line runa.example.com >> "$T/journal"
check "this site's are" test "$(address_lines runa.example.com)" = 1
rm "$T/journal"
if (address_lines runa.example.com) > "$T/out" 2>&1; then R=0; else R=1; fi
check "a log that cannot be read is not 0" test "$R" = 1

unset -f sudo sleep systemctl curl journalctl ss

# ── The whole script, against a pretend box ──────────────────────────────
echo "── deploy-oracle.sh ──"
C=1111111111111111111111111111111111111111
mkdir -p "$T/repo/web/dist" "$T/stub"
cp -R "$REPO/scripts" "$REPO/deploy" "$T/repo/"
echo shell > "$T/repo/web/dist/index.html"
BUNDLE="$(cd "$T/repo/web/dist" && find . -type f -print0 | sort -z | xargs -0 shasum -a 256 | shasum -a 256 | cut -d' ' -f1)"
stub() { { echo '#!/usr/bin/env bash'; cat; } > "$T/stub/$1"; chmod +x "$T/stub/$1"; }
stub git <<'S'
case "$1" in
  rev-parse) if [ "$2" = HEAD ]; then echo 1111111111111111111111111111111111111111; else echo main; fi ;;
  archive) for a; do case "$a" in */runa-src.tar.gz) : > "$a" ;; esac; done ;;
esac
S
stub dig <<< 'echo 203.0.113.10'
stub scp <<< 'exit 0'
stub sleep <<< 'exit 0'
stub curl <<'S'
case "$*" in
  *http_code*) echo 200 ;;
  *) printf '{"bundle_sha256":"%s","commit":"%s"}' "$SAYS_BUNDLE" "$SAYS_COMMIT" ;;
esac
S
stub ssh <<'S'
last=${!#}
case "$last" in *"bash -euo pipefail -s"*) script=$(cat) ;; *) script="" ;; esac
printf '%s\n' "$last" "$script" >> "$SSH_LOG"
case "$last $script" in
  *address_lines\ *) printf '%s' "$ADDRESS_LINES" ;;
  *"cat /opt/runa/BUILD"*) echo "$SAYS_COMMIT $SAYS_BUNDLE" ;;
esac
S
touch "$T/key"
run() { # commit and bundle the server names, access-log lines, mode
  : > "$T/ssh.log"
  if env PATH="$T/stub:$PATH" SSH_LOG="$T/ssh.log" SAYS_COMMIT="$1" SAYS_BUNDLE="$2" ADDRESS_LINES="$3" \
    RUNA_HOST=runa.example.com RUNA_BOX_IP=203.0.113.10 RUNA_SSH_KEY="$T/key" RUNA_SKIP_WEB_BUILD=1 \
    bash "$T/repo/scripts/deploy-oracle.sh" ${4:+"$4"} > "$T/out" 2>&1; then R=0; else R=$?; fi
}
run "$C" "$BUNDLE" 0
check "a good deploy says so" has "$T/out" DEPLOYED
check "and exits 0" test "$R" = 0
check "a clean Caddy log is ok, not a warning" has "$T/out" "no client addresses in Caddy's logs"
check "nothing warns but the skipped build" test "$(grep -c warn "$T/out")" = 1
run "$C" "$BUNDLE" 2
check "client addresses in the log are a warning" has "$T/out" "2 of Caddy's access-log lines"
run "$C" "$BUNDLE" ""
check "an unreadable log is not called clean" has "$T/out" "could not read Caddy's log"
run 2222 "$BUNDLE" 0
check "another commit on /version fails the deploy" test "$R" != 0
check "with no DEPLOYED line" not has "$T/out" DEPLOYED
run "$C" 3333 0
check "another bundle on /version fails it too" test "$R" != 0
check "with no DEPLOYED line either" not has "$T/out" DEPLOYED
run "$C" "$BUNDLE" 0 rollback
check "rollback exits 0" test "$R" = 0
check "and runs only the rollback on the box" test "$(grep -c 'cargo build' "$T/ssh.log")" = 0
run "$C" "$BUNDLE" 0 rolback
check "a mistyped mode deploys nothing" test "$R" = 2
check "and does not reach the box" not test -s "$T/ssh.log"

echo "── deploy-docker.sh ──"
# A running config far longer than a pipe holds, with the host at its start.
cat > "$T/live.sh" <<S
set -euo pipefail
curl() { echo runa.example.com; head -c 2000000 /dev/zero | tr '\\0' x; }
$(sed -n '/^  vhost_is_live() {/,/^  }/p' "$REPO/scripts/deploy-docker.sh")
RUNA_HOST=\$1; vhost_is_live
S
check "a live vhost is seen in a long config" bash "$T/live.sh" runa.example.com
check "and a missing one is not" not bash "$T/live.sh" other.example.com

echo "── the bundle's archive ──"
eval "$(sed -n '/^pack_bundle() {/,/^}/p' "$REPO/scripts/deploy-oracle.sh")"
mkdir -p "$T/web/dist/assets"
echo shell > "$T/web/dist/index.html"; echo chunk > "$T/web/dist/assets/main.js"
if command -v xattr >/dev/null; then xattr -w com.example.note x "$T/web/dist/assets/main.js" "$T/web/dist/index.html"; fi
pack_bundle "$T/web" "$T/web.tar.gz"
# What Linux's tar would see: every entry's name and any attribute headers.
names() { gzip -dc "$1" | python3 -I -c '
import sys, tarfile
for m in tarfile.open(fileobj=sys.stdin.buffer, mode="r|"):
    print(m.name, *(k for k in m.pax_headers if "xattr" in k.lower()))'; }
names "$T/web.tar.gz" > "$T/names"
check "holds the bundle" has "$T/names" "dist/assets/main.js"
check "and no attribute files or headers" not grep -qiE '/\._|xattr' "$T/names"
check "with every file in it once" test "$(grep -c . "$T/names")" = 4
# GNU tar from before the option existed refuses it.
OLD=$T/old; mkdir -p "$OLD"
printf '#!/usr/bin/env bash\nfor a; do [ "$a" != --no-xattrs ] || exit 64; done\nexec %s "$@"\n' "$(command -v tar)" > "$OLD/tar"
chmod +x "$OLD/tar"
(PATH="$OLD:$PATH"; pack_bundle "$T/web" "$T/old.tar.gz")
check "a tar without the option packs it too" test "$(tar -tzf "$T/old.tar.gz" | grep -c .)" = 4
check "the deploy packs with it" has "$REPO/scripts/deploy-oracle.sh" 'pack_bundle web "$PACKAGE/runa-dist.tar.gz"'

for f in "$REPO"/scripts/*.sh; do check "bash -n $(basename "$f")" bash -n "$f"; done

echo
if [ "$FAILED" = 0 ]; then echo "all passed"; else echo "some failed"; exit 1; fi
