#!/usr/bin/env bash
#
# One command, run from the Mac. Idempotent: re-run it to ship an update.
#
#   ./scripts/deploy-oracle.sh            # build, ship, install, verify
#   ./scripts/deploy-oracle.sh rollback   # put the previous version back
#
# What it does, in order: refuses to run on a dirty tree, builds the web
# bundle, records the bundle digest the same way the release workflow does,
# ships the committed source and the bundle, builds on the box, keeps a copy
# of what is installed, installs the binary/assets/unit, wires the Caddy vhost
# behind a validate-and-rollback guard, and then proves the deployment from
# outside.
#
# `rollback` installs that copy again and restarts. One generation is kept.
# To take RUNA off the box, use rollback-oracle.sh.
#
# Nothing here touches any other site's config, or a RUNA vhost that is
# already there. The Caddy step builds the new Caddyfile beside the live one,
# validates it, and only then renames it into place.

set -euo pipefail

case "${1:-deploy}" in
  deploy | rollback) MODE=${1:-deploy} ;;
  *) echo "usage: $0 [rollback]" >&2; exit 2 ;;
esac

# ── Target. No defaults for the host: guessing wrong deploys onto the wrong
# machine, and the obvious guess is whatever box you set up first.
HOST=${RUNA_HOST:?set RUNA_HOST, e.g. runa.example.com}
BOX_IP=${RUNA_BOX_IP:?set RUNA_BOX_IP, the instance public IP}
SSH_USER=${RUNA_SSH_USER:-ubuntu}
SSH_KEY=${RUNA_SSH_KEY:-$HOME/.ssh/id_ed25519}
SKIP_WEB_BUILD=${RUNA_SKIP_WEB_BUILD:-0}

# Sizing. The cgroup cap and the RUNA_* ceilings must move together, or the
# kernel kills the process and every live document dies with it:
#   peak ~= 25 MB + 40 MB rate-limiter tables + 16 MB file threads' stacks
#           + 2 x LOG_MB (history, and the holes the allocator leaves in it)
#           + CONNECTIONS x (QUEUE_KB + 4 x (1 MiB frame + 8 KB)
#                            + 2 x (1 MiB frame + 24 KB)
#                            + 2 x 64 KB receive buffer + 2 x 64 KB send buffer)
#           + 160 B x max(64 x ROOMS, 65536) records of ended rooms (~10 MB)
#           + 544 KB x 128 HTTP places x listeners (2 with RUNA_ONION=1)
#           + CONNECTIONS x 256 KB sockets of ended connections
# The queue is never less than two frames (2048 KB), whatever QUEUE_KB says.
# The defaults come to 2180 MB with the onion service on, so they suit a host
# with ~4 GB. Lower RUNA_CONNS along with the two caps for a smaller one.
# docs/DEPLOY.md, Sizing, explains the terms.
MEM_MAX=${RUNA_MEM_MAX:-2560M}
MEM_HIGH=${RUNA_MEM_HIGH:-2200M}
LOG_MB=${RUNA_LOG_MB:-256}
MAX_ROOMS=${RUNA_ROOMS:-512}
MAX_PEERS=${RUNA_PEERS:-32}
MAX_CONNS=${RUNA_CONNS:-168}
QUEUE_KB=${RUNA_QUEUE_KB:-2048}

# A neighbouring service to health-check at the end. Empty = skip. Set it
# when this host runs something else you would hate to have disturbed.
NEIGHBOUR=${RUNA_NEIGHBOUR_URL:-}

# 1 also makes RUNA reachable as a Tor onion service, so a visitor never
# hands it an IP address. Installs tor and adds one config file to it; Caddy
# and every other site are left alone. Off unless asked for.
ONION=${RUNA_ONION:-0}
# Loopback port the onion service forwards to. Never exposed.
ONION_PORT=3080

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mok\033[0m    %s\n' "$*"; }
warn() { printf '  \033[33mwarn\033[0m  %s\n' "$*"; }
die()  { printf '  \033[31mFAIL\033[0m  %s\n' "$*" >&2; exit 1; }

# The keepalive is for the build's link step and the restart countdown, both of
# which say nothing for a minute or more.
SSH="ssh -i $SSH_KEY -o ConnectTimeout=10 -o ServerAliveInterval=30 ${SSH_USER}@${BOX_IP}"

# What https://$HOST/ serves, as "<commit> <bundle sha256>", or nothing. A few
# tries, since one lost request should not fail a good deploy.
served_build() {
  local v="" commit
  for _ in 1 2 3 4 5; do
    v="$(curl -s --max-time 5 "https://$HOST/version" || true)"
    commit="$(printf '%s' "$v" | sed -nE 's/.*"commit":"([^"]*)".*/\1/p')"
    if [ -n "$commit" ]; then
      echo "$commit $(printf '%s' "$v" | sed -nE 's/.*"bundle_sha256":"([^"]*)".*/\1/p')"
      return 0
    fi
    sleep "${RUNA_RETRY_SECS:-2}"
  done
}

[ -f "$SSH_KEY" ] || die "ssh key not found: $SSH_KEY  (set RUNA_SSH_KEY)"

# ── Rollback ─────────────────────────────────────────────────────────────
if [ "$MODE" = rollback ]; then
  bold "Rollback on $BOX_IP"
  $SSH true 2>/dev/null || die "cannot ssh to $BOX_IP. Try: ssh-add $SSH_KEY"
  { cat scripts/oracle-box.sh; echo rollback_previous; } | $SSH "bash -euo pipefail -s" \
    || die "the rollback did not finish; the lines above say why"
  ok "the kept version is installed and running"
  KEPT="$($SSH "cat /opt/runa/BUILD")"
  SERVED="$(served_build)"
  [ -n "$SERVED" ] || die "https://$HOST/version does not answer. Check: sudo journalctl -u caddy --since '5 min ago' | tail -30"
  if [ "$SERVED" != "$KEPT" ] && [ "${KEPT%% *}" != unknown ]; then
    die "https://$HOST/ serves $SERVED, not $KEPT"
  fi
  ok "https://$HOST/ serves commit ${SERVED%% *}"
  bold "ROLLED BACK  https://$HOST/"
  echo "  /etc/runa/runa.env was left as it is; the copy from before the deploy is"
  echo "  /opt/runa.previous/runa.env. The unit's MemoryMax and MemoryHigh are the"
  echo "  old ones again. Tabs opened on the newer version need a reload."
  exit 0
fi

# Pack $1/dist into $2. macOS's tar also packs the attributes macOS puts on
# files, and Linux's tar unpacks those as a ._name file beside each: the box
# then served 105 files the bundle's digest knows nothing of. GNU tar packs
# no attributes unless asked, and older ones refuse the option.
pack_bundle() {
  local plain=()
  if tar --no-xattrs -cf /dev/null -C "$1" dist/index.html 2>/dev/null; then plain=(--no-xattrs); fi
  COPYFILE_DISABLE=1 tar ${plain[@]+"${plain[@]}"} -czf "$2" -C "$1" dist
}

# ── 1. Local preflight ───────────────────────────────────────────────────
bold "1/8  Preflight"
ok "ssh key present"

if [ -n "$(git status --porcelain)" ]; then
  die "working tree is dirty. git archive ships the COMMITTED tree, so
        uncommitted work would be silently left behind. Commit or stash first."
fi
ok "working tree clean"

COMMIT="$(git rev-parse HEAD)"
BRANCH="$(git rev-parse --abbrev-ref HEAD)"
ok "shipping ${COMMIT:0:12} from $BRANCH"

# Grey cloud, not orange. A proxied record would put Cloudflare in the
# position of seeing every room path.
RESOLVED="$(dig +short "$HOST" A | head -1)"
if [ "$RESOLVED" != "$BOX_IP" ]; then
  if [ -z "$RESOLVED" ]; then
    die "$HOST does not resolve. Add an A record -> $BOX_IP, DNS only."
  fi
  die "$HOST resolves to $RESOLVED, not $BOX_IP.
        A 172.67.* or 104.21.* answer means the Cloudflare record is still
        proxied (orange cloud). Switch it to DNS only before deploying."
fi
ok "$HOST -> $BOX_IP, unproxied"

$SSH true 2>/dev/null || die "cannot ssh to $BOX_IP. Try: ssh-add $SSH_KEY"
ok "ssh reachable"

# Both of these fail at the *end* of a build that takes 10-20 minutes on a
# small instance, which is a miserable way to find out. Check them in one
# second instead.
$SSH "test -f \$HOME/.cargo/env || command -v cargo >/dev/null" \
  || die "cargo not found on the box. Install it:
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y"
ok "cargo present"

$SSH "command -v cc >/dev/null" \
  || die "no C toolchain on the box — rustc uses 'cc' as its linker driver, so
        the build will run for many minutes and then fail at the link step.
        Ubuntu Minimal images ship without it. Install it:
        sudo apt update && sudo apt install -y build-essential"
ok "C toolchain present"

# ── 2. Build the web bundle ──────────────────────────────────────────────
bold "2/8  Web bundle"
if [ "$SKIP_WEB_BUILD" = "1" ]; then
  warn "skipped (RUNA_SKIP_WEB_BUILD=1); reusing web/dist"
  [ -f web/dist/index.html ] || die "web/dist/index.html missing — cannot skip"
else
  (cd web && npm ci --silent && npm run build >/dev/null) || die "web build failed"
fi
ok "web/dist built"

# The release workflow hashes from inside dist. Doing it from the repo root
# yields a different digest for identical bytes, so /version would never
# match a released bundle.
BUNDLE_SHA="$(cd web/dist && find . -type f -print0 | sort -z | xargs -0 shasum -a 256 | shasum -a 256 | cut -d' ' -f1)"
ok "bundle sha256 ${BUNDLE_SHA:0:16}…"

# ── 3. Package ───────────────────────────────────────────────────────────
bold "3/8  Package"
PACKAGE="$(mktemp -d)"
trap 'rm -rf "$PACKAGE"' EXIT
git archive --format=tar.gz -o "$PACKAGE/runa-src.tar.gz" HEAD
pack_bundle web "$PACKAGE/runa-dist.tar.gz"
ok "source + bundle packaged"

# ── 4. Ship ──────────────────────────────────────────────────────────────
bold "4/8  Ship"
scp -q -i "$SSH_KEY" \
  "$PACKAGE/runa-src.tar.gz" "$PACKAGE/runa-dist.tar.gz" \
  deploy/runa.service deploy/runa.env deploy/Caddyfile.runa \
  "${SSH_USER}@${BOX_IP}:/tmp/"
ok "uploaded to /tmp on the box"

# ── 5. Build on the box ──────────────────────────────────────────────────
bold "5/8  Build on the box (several minutes on 2 OCPU; niced)"
$SSH "COMMIT=$COMMIT BUNDLE_SHA=$BUNDLE_SHA bash -euo pipefail -s" <<'REMOTE'
  if [ -f "$HOME/.cargo/env" ]; then source "$HOME/.cargo/env"; fi
  command -v cargo >/dev/null || { echo "cargo not found on the box"; exit 1; }

  rm -rf ~/runa && mkdir -p ~/runa
  tar -xzf /tmp/runa-src.tar.gz -C ~/runa
  cd ~/runa

  # --locked so the box resolves the exact dependency versions CI tested.
  RUNA_COMMIT="$COMMIT" RUNA_BUNDLE_SHA256="$BUNDLE_SHA" \
    nice -n 10 cargo build --release --locked -p runa-server
REMOTE
ok "runa-server built"

# ── 5b. Onion service (RUNA_ONION=1 only) ─────────────────────────────────
# Before the install step, so RUNA restarts once, already knowing its onion
# address, rather than twice.
if [ "$ONION" = "1" ]; then
  bold "5b   Onion service"
  { cat scripts/oracle-box.sh; cat <<'REMOTE'; } | $SSH "ONION_PORT=$ONION_PORT bash -euo pipefail -s"
  TOR_WAS=$(tor_start_id)
  # tor comes from the Tor Project's own repository, not Ubuntu's. Ubuntu ships
  # it in universe, which gets no routine security updates: 24.04 was still on
  # 0.4.9.11 in November 2026, open to a remote crash (CVE-2026-87724) and
  # missing the onion-service fixes in 0.4.9.14. The signing key is checked
  # against the fingerprint the Tor Project publishes before apt trusts it.
  TOR_FPR=A3C4F0F979CAA22CDBA8F512EE8CBC9E886DDD89
  KEYRING=/usr/share/keyrings/deb.torproject.org-keyring.gpg
  if ! command -v gpg >/dev/null; then
    sudo apt-get update -qq
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq gnupg >/dev/null
  fi
  if ! sudo test -s "$KEYRING"; then
    KEYTMP=$(mktemp -d)
    curl -fsSL --proto '=https' --tlsv1.2 \
      "https://deb.torproject.org/torproject.org/${TOR_FPR}.asc" -o "$KEYTMP/key.asc"
    GOT=$(gpg --show-keys --with-colons "$KEYTMP/key.asc" | awk -F: '/^fpr:/ && !n {print $10; n=1}')
    if [ "$GOT" != "$TOR_FPR" ]; then
      echo "  Tor Project key fingerprint is $GOT, expected $TOR_FPR; not trusting it" >&2
      rm -rf "$KEYTMP"
      exit 1
    fi
    gpg --dearmor < "$KEYTMP/key.asc" | sudo tee "$KEYRING" >/dev/null
    rm -rf "$KEYTMP"
  fi
  CODENAME=$(. /etc/os-release && echo "$VERSION_CODENAME")
  printf 'Types: deb\nURIs: https://deb.torproject.org/torproject.org/\nSuites: %s\nComponents: main\nSigned-By: %s\n' \
    "$CODENAME" "$KEYRING" | sudo tee /etc/apt/sources.list.d/tor.sources >/dev/null
  # unattended-upgrades applies Tor's security releases the way it does Ubuntu's.
  echo 'Unattended-Upgrade::Origins-Pattern:: "origin=TorProject";' \
    | sudo tee /etc/apt/apt.conf.d/52runa-torproject >/dev/null
  sudo apt-get update -qq
  # confold: /etc/tor/torrc carries the %include line below, so an upgrade must
  # keep it rather than stop to ask about the packaged version.
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    -o Dpkg::Options::=--force-confold tor deb.torproject.org-keyring >/dev/null
  echo "  tor $(tor --version | sed -nE '1s/^Tor version ([0-9.]*[0-9]).*/\1/p') from the Tor Project repository"
  sudo install -d -o debian-tor -g debian-tor -m 700 /var/lib/tor/runa
  sudo mkdir -p /etc/tor/torrc.d
  CHANGED=0
  if ! sudo grep -q '^%include /etc/tor/torrc.d' /etc/tor/torrc; then
    echo '%include /etc/tor/torrc.d/*.conf' | sudo tee -a /etc/tor/torrc >/dev/null
    CHANGED=1
  fi
  CONF=/etc/tor/torrc.d/runa.conf
  PREVIOUS=$(mktemp)
  sudo test -f "$CONF" && sudo cp "$CONF" "$PREVIOUS" || : > "$PREVIOUS"
  # ExportCircuitID: each connection opens with a PROXY line naming its
  # circuit, which RUNA uses as the client for rate limiting — without it,
  # every onion visitor would share one set of limits. Proof of work makes
  # opening circuits in bulk expensive, since each is a fresh allowance.
  write_conf() {
    {
      echo "HiddenServiceDir /var/lib/tor/runa/"
      echo "HiddenServiceVersion 3"
      echo "HiddenServicePort 80 127.0.0.1:${ONION_PORT}"
      echo "HiddenServiceExportCircuitID haproxy"
      [ "$1" = "pow" ] && echo "HiddenServicePoWDefensesEnabled 1"
      # At most 64 streams at once on one circuit, and a circuit that asks for
      # more is torn down. A Tor Browser opens at most six HTTP connections to
      # one site and a websocket per open room, so a visitor is far below it.
      echo "HiddenServiceMaxStreams 64"
      echo "HiddenServiceMaxStreamsCloseCircuit 1"
      true
    } | sudo tee "$CONF" >/dev/null
  }
  verify() { sudo -u debian-tor tor --verify-config -f /etc/tor/torrc >/dev/null 2>&1; }
  write_conf pow
  if ! verify; then
    write_conf nopow
    if verify; then
      echo "  WARNING: this tor build has no proof-of-work defence; running without it" >&2
    else
      echo "  tor config does not validate; restoring the previous one" >&2
      if [ -s "$PREVIOUS" ]; then sudo cp "$PREVIOUS" "$CONF"; else sudo rm -f "$CONF"; fi
      exit 1
    fi
  fi
  sudo cmp -s "$CONF" "$PREVIOUS" || CHANGED=1
  sudo systemctl enable tor >/dev/null 2>&1 || true
  tor_apply "$CHANGED"
  echo "  onion address: $(sudo cat /var/lib/tor/runa/hostname)"
  let_onion_visitors_back "$TOR_WAS"
REMOTE
  ok "onion service configured"
fi

# ── 6. Install ───────────────────────────────────────────────────────────
bold "6/8  Install"
INSTALL_FAILED="the install did not finish. If the lines above say the new build was
        put in place and did not come up, ./scripts/deploy-oracle.sh rollback
        puts the previous version back. Otherwise the old one is still running."
SETTINGS="MEM_MAX=$MEM_MAX MEM_HIGH=$MEM_HIGH LOG_MB=$LOG_MB MAX_ROOMS=$MAX_ROOMS \
  MAX_PEERS=$MAX_PEERS MAX_CONNS=$MAX_CONNS QUEUE_KB=$QUEUE_KB \
  ONION=$ONION ONION_PORT=$ONION_PORT COMMIT=$COMMIT BUNDLE_SHA=$BUNDLE_SHA"
{ cat scripts/oracle-box.sh; cat <<'REMOTE'; } | $SSH "$SETTINGS bash -euo pipefail -s" || die "$INSTALL_FAILED"
  # Everything slow or likely to fail comes first. The running server's files
  # are replaced at the very end, in one go, right before the restart.
  keep_previous "$COMMIT $BUNDLE_SHA"
  stage_bundle /tmp/runa-dist.tar.gz "$COMMIT $BUNDLE_SHA"

  sudo mkdir -p /etc/runa
  # Never clobber operator-tuned limits on a redeploy.
  if [ ! -f /etc/runa/runa.env ]; then
    sudo install -m 644 /tmp/runa.env /etc/runa/runa.env
    # Apply the sizing this deploy was invoked with.
    sudo sed -i \
      -e "s/^RUNA_MAX_TOTAL_LOG_MB=.*/RUNA_MAX_TOTAL_LOG_MB=$LOG_MB/" \
      -e "s/^RUNA_MAX_ROOMS=.*/RUNA_MAX_ROOMS=$MAX_ROOMS/" \
      -e "s/^RUNA_MAX_PEERS=.*/RUNA_MAX_PEERS=$MAX_PEERS/" \
      -e "s/^RUNA_MAX_CONNECTIONS=.*/RUNA_MAX_CONNECTIONS=$MAX_CONNS/" \
      -e "s/^RUNA_MAX_QUEUE_KB=.*/RUNA_MAX_QUEUE_KB=$QUEUE_KB/" \
      /etc/runa/runa.env
    echo "installed /etc/runa/runa.env (log=${LOG_MB}MB conns=$MAX_CONNS)"
  else
    echo "kept existing /etc/runa/runa.env — edit it by hand to resize"
    # A file from an older deploy can allow far more memory than the unit
    # this deploy installs lets the server have. The same sum as the server's
    # own worst_case_mib (server/tests/settings.rs holds the two together).
    awk -v high="$MEM_HIGH" -v onion="$ONION" -f ~/runa/scripts/sizing.awk /etc/runa/runa.env
  fi
  # The cgroup caps live in the unit, which is always rewritten, so they
  # follow the sizing the deploy was invoked with.
  sed -e "s/^MemoryMax=.*/MemoryMax=$MEM_MAX/" \
      -e "s/^MemoryHigh=.*/MemoryHigh=$MEM_HIGH/" \
      /tmp/runa.service | sudo tee /etc/systemd/system/runa.service >/dev/null
  sudo chmod 644 /etc/systemd/system/runa.service

  # Required behind Caddy, which this script puts in front of RUNA. An env file
  # installed before the template carried it would leave every visitor sharing
  # one set of per-IP limits, and a redeploy never rewrites that file.
  if ! grep -q '^RUNA_TRUSTED_PROXY=1' /etc/runa/runa.env; then
    echo 'RUNA_TRUSTED_PROXY=1' | sudo tee -a /etc/runa/runa.env >/dev/null
    echo "added RUNA_TRUSTED_PROXY=1 to /etc/runa/runa.env; it was missing"
  fi

  # A failed accept is logged under axum, which the old default filter hid.
  # Only the untouched default is changed; a filter tuned by hand is kept.
  sudo sed -i 's/^RUST_LOG=runa_server=info$/RUST_LOG=runa_server=info,axum=error/' /etc/runa/runa.env

  # The key that lets open rooms outlive a restart. Generated once and never
  # replaced: the process being stopped signs its tickets with the key it
  # started with, and the one starting must read them with the same.
  if ! sudo test -s /etc/runa/restart.env; then
    # Piped from the shell's own printf, so the key never appears in the
    # process list the way an argument to sudo would.
    KEY=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')
    printf 'RUNA_RESTART_KEY=%s\n' "$KEY" | sudo sh -c 'umask 077; cat > /etc/runa/restart.env'
    unset KEY
    echo "created /etc/runa/restart.env: open rooms carry over from the next restart on"
    echo "(this restart is done by the running binary, which may predate the handover)"
  fi

  # The onion listener and the address clearnet pages advertise. Rewritten on
  # every onion deploy, since the address is tor's, not ours to remember.
  if [ "$ONION" = "1" ]; then
    ADDR=$(sudo cat /var/lib/tor/runa/hostname)
    sudo sed -i -e '/^RUNA_ONION_BIND=/d' -e '/^RUNA_ONION_URL=/d' /etc/runa/runa.env
    printf 'RUNA_ONION_BIND=127.0.0.1:%s\nRUNA_ONION_URL=http://%s\n' "$ONION_PORT" "$ADDR" \
      | sudo tee -a /etc/runa/runa.env >/dev/null
    echo "onion listener on 127.0.0.1:$ONION_PORT for http://$ADDR"
  fi

  # The kernel grows a TCP socket's buffers on its own, up to 6 MB to receive
  # and 4 MB to send by default. RUNA fixes its own sockets' buffers, but the
  # proxy's sockets (Caddy's, tor's) to slow clients would still grow, and
  # enough of them take the whole box's TCP memory to its limit, past which
  # every TCP socket on the host is refused buffer space. 1 MB keeps
  # loopback as fast as before and a 100 ms round trip at about 7 MB/s
  # (docs/DEPLOY.md, Sizing). rmem_max and wmem_max cap what a program may
  # ask for explicitly; 1 MB also lets RUNA_SOCKET_*BUF_KB go up to 512.
  # Save the box's own values once, before the first write, so the cap can be
  # undone (deleting the drop-in alone leaves it in force until a reboot).
  if [ ! -e /etc/runa/sysctl-tcp.before ]; then
    sudo install -d -m 0755 /etc/runa
    {
      echo "# Values before the RUNA deploy first capped them; docs/DEPLOY.md, Sizing, has the undo."
      for k in net.ipv4.tcp_rmem net.ipv4.tcp_wmem net.core.rmem_max net.core.wmem_max; do
        echo "$k = $(sysctl -n "$k" | tr '\t' ' ')"
      done
    } | sudo install -m 0600 /dev/stdin /etc/runa/sysctl-tcp.before
    echo "saved the box's TCP buffer sysctls to /etc/runa/sysctl-tcp.before"
  fi
  printf '%s\n' \
    '# Written by the RUNA deploy (deploy-oracle.sh); see docs/DEPLOY.md, Sizing.' \
    'net.ipv4.tcp_rmem = 4096 131072 1048576' \
    'net.ipv4.tcp_wmem = 4096 16384 1048576' \
    'net.core.rmem_max = 1048576' \
    'net.core.wmem_max = 1048576' \
    | sudo tee /etc/sysctl.d/60-runa-tcp.conf >/dev/null
  sudo sysctl -q -p /etc/sysctl.d/60-runa-tcp.conf
  echo "TCP buffer autotuning capped at 1 MB box-wide (/etc/sysctl.d/60-runa-tcp.conf)"

  sudo systemctl daemon-reload
  sudo systemctl enable runa >/dev/null 2>&1 || true
  LIVE=$(open_connections)
  if [ "${LIVE:-0}" -gt 0 ]; then
    echo "$LIVE connection(s) open: each open room gets a restart countdown, the"
    echo "restart waits it out (RUNA_SHUTDOWN_GRACE_SECS, 60 s by default), and the"
    echo "rooms carry over to the new process. Not when this installs 0.6.0 over"
    echo "0.5.x: those rooms come back empty or not at all, and their documents are"
    echo "only in the open tabs (docs/DEPLOY.md, Upgrading from 0.5.x to 0.6.0)"
  else
    echo "no open connections; restarting straight away"
  fi
  swap_and_restart ~/runa/target/release/runa-server
  await_build "$COMMIT $BUNDLE_SHA"
  rm -f /tmp/runa-src.tar.gz /tmp/runa-dist.tar.gz /tmp/runa.service /tmp/runa.env
REMOTE
ok "binary, assets, unit installed and service restarted"

# ── 7. Caddy ─────────────────────────────────────────────────────────────
bold "7/8  Caddy vhost"
$SSH "RUNA_HOST=$HOST bash -euo pipefail -s" <<'REMOTE'
  CADDYFILE=/etc/caddy/Caddyfile

  # Caddy's own apt repository is outside unattended-upgrades' default list,
  # so a box can sit on an old Caddy with fixed releases waiting: this one was
  # on 2.11.7 in November 2026 while 2.11.9 carried security fixes. Allow that
  # origin, but only where Caddy really comes from it.
  # Captured first and matched without a pipe: under pipefail, `grep -q` stops
  # reading at the first match, apt-cache dies of SIGPIPE on its long output,
  # and the whole test reads as false. That is what kept this file off the box.
  CADDY_POLICY=$(apt-cache policy caddy 2>/dev/null || true)
  case "$CADDY_POLICY" in
    *dl.cloudsmith.io/public/caddy/stable*)
      echo 'Unattended-Upgrade::Origins-Pattern:: "origin=cloudsmith/caddy/stable";' \
        | sudo tee /etc/apt/apt.conf.d/52runa-caddy >/dev/null
      echo "  unattended-upgrades will patch Caddy from its own repository"
      ;;
  esac

  # Whether the vhost is in the *running* config, which is not the same
  # question as whether it is in the file. Caddy's reload goes through its
  # admin API and can no-op silently, leaving the packaged default loaded:
  # port 80 answers, 443 does not, and no ACME attempt is ever made — which
  # looks exactly like a certificate problem and is not one.
  # Same pipefail trap as above, with the whole running config as input.
  vhost_is_live() {
    local live
    live=$(curl -sf --max-time 3 http://127.0.0.1:2019/config/ 2>/dev/null || true)
    case "$live" in *"$RUNA_HOST"*) return 0 ;; *) return 1 ;; esac
  }

  # Private scratch space: the box's Caddyfile holds other sites' settings
  # too, so no copy of it goes anywhere world-readable.
  WORK=$(mktemp -d)
  NEW=""
  cleanup() {
    rm -rf "$WORK"
    if [ -n "$NEW" ]; then sudo rm -f "$NEW"; fi
  }
  trap cleanup EXIT

  # The shipped vhost names runa.example.com; this box serves RUNA_HOST.
  # The host has to be the first thing on its line for the block to match.
  sed "s/^runa\.example\.com[[:space:]]*{/${RUNA_HOST} {/" /tmp/Caddyfile.runa > "$WORK/vhost"

  if sudo grep -q "^${RUNA_HOST}[[:space:]]*{" "$CADDYFILE"; then
    # An existing vhost is never edited here: the one on a running box may
    # have been written by hand, and a mistake in this file takes TLS down
    # for every site on it. If it differs from the shipped copy, say what
    # the shipped copy adds and leave the change to the operator. The block
    # is read (not written) with the walk rollback-oracle.sh uses.
    vhost_block() {
      awk -v host="$RUNA_HOST" '
        $0 ~ "^" host "[[:space:]]*\\{" { inb=1; depth=0 }
        inb { print; depth += gsub(/\{/,"{") - gsub(/\}/,"}"); if (depth<=0) { inb=0 } }
      ' "$1"
    }
    sudo cat "$CADDYFILE" > "$WORK/current"
    vhost_block "$WORK/current" > "$WORK/current.block"
    vhost_block "$WORK/vhost" > "$WORK/vhost.block"
    if ! cmp -s "$WORK/current.block" "$WORK/vhost.block"; then
      echo "  NOTICE: the $RUNA_HOST vhost in $CADDYFILE differs from deploy/Caddyfile.runa."
      echo "  This deploy does not edit an existing vhost. If the block lacks them, add"
      echo "  these lines inside it by hand, keeping its log and tls lines, with the"
      echo "  reverse_proxy lines in place of the plain 'reverse_proxy 127.0.0.1:3000':"
      echo
      echo "      request_body /api/* {"
      echo "          max_size 96KB"
      echo "      }"
      echo "      reverse_proxy 127.0.0.1:3000 {"
      echo "          transport http {"
      echo "              keepalive 5s"
      echo "          }"
      echo "      }"
      echo
      echo "  Then: sudo caddy validate --config $CADDYFILE --adapter caddyfile"
      echo "  and:  sudo systemctl reload caddy, while rooms are quiet: a reload closes"
      echo "  every open websocket on the box. See docs/DEPLOY.md, HTTP limits."
    fi
    if vhost_is_live; then
      echo "  vhost present and live; leaving it alone"
      exit 0
    fi
    echo "  vhost is in the file but NOT in the running config — restarting Caddy"
    sudo caddy validate --config "$CADDYFILE" --adapter caddyfile >/dev/null 2>&1 \
      || { echo "  Caddyfile does not validate; refusing to restart" >&2; exit 1; }
    sudo systemctl restart caddy
    sleep 3
    vhost_is_live && echo "  vhost now live" \
      || echo "  WARNING: still not in the running config; check 'systemctl status caddy'" >&2
    exit 0
  fi

  # A broken Caddyfile takes every site on this box down, so the new file is
  # built and validated beside the live one and only then renamed over it,
  # which is atomic. Until that rename the live file is untouched, so a
  # failure anywhere before it needs no restore. The backup is for a reload
  # that goes wrong.
  NEW=$(sudo mktemp "${CADDYFILE}.new.XXXXXX")
  { sudo cat "$CADDYFILE"; printf '\n'; cat "$WORK/vhost"; } | sudo tee "$NEW" >/dev/null
  if ! sudo caddy validate --config "$NEW" --adapter caddyfile >/dev/null 2>&1; then
    echo "Caddyfile with the vhost added failed validation; $CADDYFILE is untouched" >&2
    exit 1
  fi
  BACKUP="${CADDYFILE}.bak.$(date +%s)"
  sudo cp -p "$CADDYFILE" "$BACKUP"
  sudo chown --reference="$CADDYFILE" "$NEW"
  sudo chmod --reference="$CADDYFILE" "$NEW"
  sudo mv "$NEW" "$CADDYFILE"
  NEW=""
  if ! sudo systemctl reload caddy; then
    echo "Caddy reload failed with the vhost added; the previous file is at $BACKUP" >&2
    exit 1
  fi
  echo "vhost appended, validated, Caddy reloaded (backup at $BACKUP)"
REMOTE
ok "Caddy configured"

# ── 8. Prove it ──────────────────────────────────────────────────────────
bold "8/8  Verify"

$SSH "sudo ss -ltnp 2>/dev/null | grep -q '127.0.0.1:3000'" \
  && ok "listening on loopback only" \
  || die "not bound to 127.0.0.1:3000 — check: sudo ss -ltnp | grep 3000"

echo "  waiting for certificate issuance…"
for i in $(seq 1 30); do
  CODE="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "https://$HOST/" || true)"
  [ "$CODE" = "200" ] && break
  sleep 2
done
[ "${CODE:-}" = "200" ] || die "https://$HOST/ returned ${CODE:-no response} after 60s.
        Check: sudo journalctl -u caddy --since '5 min ago' | tail -30"
ok "https://$HOST/ serves 200"

# The server on the box already said it is this build. If the outside gets
# another answer, visitors are not getting what was just deployed.
SERVED="$(served_build)"
[ "${SERVED%% *}" = "$COMMIT" ] \
  || die "https://$HOST/version reports commit ${SERVED%% *}, not $COMMIT"
ok "/version reports the deployed commit"
[ "$SERVED" = "$COMMIT $BUNDLE_SHA" ] \
  || die "https://$HOST/version reports bundle ${SERVED#* }, not $BUNDLE_SHA"
ok "/version reports the built bundle digest"

# What the server says about its own settings and memory, by its own
# arithmetic: the ceiling line, and an error for each value it could not read
# or for a ceiling over the unit's caps.
SAYS="$($SSH "sudo journalctl _SYSTEMD_INVOCATION_ID=\$(systemctl show -p InvocationID --value runa) --no-pager -o cat \
      | grep -E 'worst_case_mib|is set but'" || true)"
# Without the log's colours, and without the ceiling line's explanation.
printf '%s\n' "$SAYS" | sed -e $'s/\x1b\\[[0-9;]*m//g' -e 's/^/  server: /' -e 's/retained ciphertext will not.* fit the host //'
case "$SAYS" in
  *"is set but"* | *"lower than worst_case_mib"*)
    warn "the server logged a problem with its settings, above. Fix /etc/runa/runa.env and restart runa" ;;
esac

# The requests above went through Caddy, so its log would have a fresh line.
LEAKED="$({ cat scripts/oracle-box.sh; echo "address_lines '$HOST'"; } | $SSH "bash -euo pipefail -s" || true)"
case "$LEAKED" in
  0) ok "no client addresses in Caddy's logs for $HOST" ;;
  '' | *[!0-9]*) warn "could not read Caddy's log, so it was not checked for client addresses" ;;
  *) warn "$LEAKED of Caddy's access-log lines for $HOST carry a client address; check the log directives" ;;
esac

if [ "$ONION" = "1" ]; then
  ONION_ADDR="$($SSH "sudo cat /var/lib/tor/runa/hostname")"
  $SSH "sudo ss -ltn 2>/dev/null | grep -q '127.0.0.1:$ONION_PORT'" \
    && ok "onion listener on loopback only" \
    || die "no listener on 127.0.0.1:$ONION_PORT — check: sudo journalctl -u runa | grep onion"
  curl -sI --max-time 5 "https://$HOST/version" | grep -qi "^onion-location: http://$ONION_ADDR" \
    && ok "clearnet pages advertise the onion address to Tor Browser" \
    || warn "no Onion-Location header on https://$HOST/"
  # A new onion address takes a minute or two to be published to the Tor
  # network. Fetch through tor itself, on the box, until it answers.
  echo "  reaching http://$ONION_ADDR through tor (can take a few minutes the first time)…"
  REACHED=""
  for _ in $(seq 1 24); do
    if $SSH "curl -s --max-time 20 --socks5-hostname 127.0.0.1:9050 http://$ONION_ADDR/version" \
        | grep -q "\"commit\":\"$COMMIT\""; then
      REACHED=1; break
    fi
    sleep 10
  done
  [ -n "$REACHED" ] \
    && ok "http://$ONION_ADDR serves the deployed commit over tor" \
    || warn "not reachable over tor yet; publication can lag — retry: curl --socks5-hostname 127.0.0.1:9050 http://$ONION_ADDR/version"
fi

if [ -n "$NEIGHBOUR" ]; then
  N="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$NEIGHBOUR" || true)"
  [ "$N" = "200" ] \
    && ok "$NEIGHBOUR still healthy" \
    || warn "$NEIGHBOUR returned $N — check before walking away"
fi

echo
bold "DEPLOYED  https://$HOST/"
[ "$ONION" = "1" ] && bold "ONION     http://$ONION_ADDR/  (open in Tor Browser)"
echo "  Open it in two windows, create a room, and confirm both edit live and"
echo "  the peer count reads 2 PEERS on each — the WebSocket path is the part"
echo "  curl does not exercise."
echo "  To go back to the version before this one: ./scripts/deploy-oracle.sh rollback"
