#!/usr/bin/env bash
#
# One command, run from the Mac. Idempotent: re-run it to ship an update.
#
#   ./scripts/deploy-oracle.sh
#
# What it does, in order: refuses to run on a dirty tree, builds the web
# bundle, records the bundle digest the same way the release workflow does,
# ships the committed source and the bundle, builds on the box, installs the
# binary/assets/unit, wires the Caddy vhost behind a validate-and-rollback
# guard, and then proves the deployment from outside.
#
# Nothing here touches any other site's config, or a RUNA vhost that is
# already there. The Caddy step builds the new Caddyfile beside the live one,
# validates it, and only then renames it into place.

set -euo pipefail

# ── Target. No defaults for the host: guessing wrong deploys onto the wrong
# machine, and the obvious guess is whatever box you set up first.
HOST=${RUNA_HOST:?set RUNA_HOST, e.g. runa.example.com}
BOX_IP=${RUNA_BOX_IP:?set RUNA_BOX_IP, the instance public IP}
SSH_USER=${RUNA_SSH_USER:-ubuntu}
SSH_KEY=${RUNA_SSH_KEY:-$HOME/.ssh/id_ed25519}
SKIP_WEB_BUILD=${RUNA_SKIP_WEB_BUILD:-0}

# Sizing. The cgroup cap and the RUNA_* ceilings must move together, or the
# kernel kills the process and every live document dies with it:
#   peak ~= 25 MB + 1.4 x LOG_MB + CONNECTIONS x (QUEUE_KB + 3 x 1 MiB frame
#           + 2 x 64 KB kernel receive queue + 2 x 64 KB send queue) + ~32 MB
#           + 160 B x max(64 x ROOMS, 65536) records of ended rooms (~10 MB)
#           + 544 KB x 128 HTTP places x listeners (2 with RUNA_ONION=1)
# The queue is never less than two frames (2048 KB), whatever QUEUE_KB says.
# Defaults suit a host with ~4 GB to spare. Override for a bigger one.
MEM_MAX=${RUNA_MEM_MAX:-2G}
MEM_HIGH=${RUNA_MEM_HIGH:-1700M}
LOG_MB=${RUNA_LOG_MB:-400}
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

SSH="ssh -i $SSH_KEY -o ConnectTimeout=10 ${SSH_USER}@${BOX_IP}"

# ── 1. Local preflight ───────────────────────────────────────────────────
bold "1/8  Preflight"

[ -f "$SSH_KEY" ] || die "ssh key not found: $SSH_KEY  (set RUNA_SSH_KEY)"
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
git archive --format=tar.gz -o /tmp/runa-src.tar.gz HEAD
tar -czf /tmp/runa-dist.tar.gz -C web dist
ok "source + bundle packaged"

# ── 4. Ship ──────────────────────────────────────────────────────────────
bold "4/8  Ship"
scp -q -i "$SSH_KEY" \
  /tmp/runa-src.tar.gz /tmp/runa-dist.tar.gz \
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
  $SSH "ONION_PORT=$ONION_PORT bash -euo pipefail -s" <<'REMOTE'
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
  if ! sudo grep -q '^%include /etc/tor/torrc.d' /etc/tor/torrc; then
    echo '%include /etc/tor/torrc.d/*.conf' | sudo tee -a /etc/tor/torrc >/dev/null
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
  sudo systemctl enable tor >/dev/null 2>&1 || true
  sudo systemctl restart tor@default
  for _ in $(seq 1 30); do
    sudo test -s /var/lib/tor/runa/hostname && break
    sleep 1
  done
  sudo test -s /var/lib/tor/runa/hostname \
    || { echo "  tor did not create the onion address; check: sudo journalctl -u tor@default" >&2; exit 1; }
  echo "  onion address: $(sudo cat /var/lib/tor/runa/hostname)"
REMOTE
  ok "onion service configured"
fi

# ── 6. Install ───────────────────────────────────────────────────────────
bold "6/8  Install"
$SSH "MEM_MAX=$MEM_MAX MEM_HIGH=$MEM_HIGH LOG_MB=$LOG_MB MAX_ROOMS=$MAX_ROOMS \
      MAX_PEERS=$MAX_PEERS MAX_CONNS=$MAX_CONNS QUEUE_KB=$QUEUE_KB \
      ONION=$ONION ONION_PORT=$ONION_PORT \
      bash -euo pipefail -s" <<'REMOTE'
  sudo install -m 755 ~/runa/target/release/runa-server /usr/local/bin/runa-server

  # Stage the bundle beside the live one and swap, so a half-extracted
  # archive is never served.
  sudo rm -rf /opt/runa.staged
  sudo mkdir -p /opt/runa.staged
  sudo tar -xzf /tmp/runa-dist.tar.gz -C /opt/runa.staged
  # DynamicUser=yes means an unpredictable UID that needs world-readable assets.
  sudo chmod -R a+rX /opt/runa.staged
  sudo rm -rf /opt/runa.previous
  if [ -d /opt/runa ]; then sudo mv /opt/runa /opt/runa.previous; fi
  sudo mv /opt/runa.staged /opt/runa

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
    # The worst case the kept values allow, by the closed form in DEPLOY.md
    # (Config::worst_case_bytes), against the MemoryHigh this deploy installs.
    # A file from an older deploy can allow far more than the unit's cap.
    awk -F= -v high="$MEM_HIGH" -v onion="$ONION" '
      # A quoted value is a string after gsub, and awk compares strings as
      # text ("128" < "8"), so +0 makes each one a number again.
      { v = $2; gsub(/["\047]/, "", v); v = v + 0 }
      /^RUNA_MAX_TOTAL_LOG_MB=/ { log_mb = v }
      /^RUNA_MAX_CONNECTIONS=/  { conns = v }
      /^RUNA_MAX_ROOMS=/        { rooms = v }
      /^RUNA_MAX_QUEUE_KB=/     { queue = v }
      /^RUNA_MAX_FRAME=/        { frame = v }
      /^RUNA_MAX_HTTP_CONNECTIONS=/ { http = v }
      /^RUNA_SOCKET_RCVBUF_KB=/ { rcv = v }
      /^RUNA_SOCKET_SNDBUF_KB=/ { snd = v }
      /^RUNA_ONION_BIND=/       { if (v != "") listeners = 2 }
      END {
        if (log_mb == "") log_mb = 512
        if (conns == "")  conns = 1024
        if (rooms == "")  rooms = 512
        if (queue == "")  queue = 4096
        if (frame == "")  frame = 1048576
        if (http == "")   http = 128
        if (http < 8)     http = 8
        if (rcv == "")    rcv = 64
        if (rcv < 16)     rcv = 16
        if (rcv > 4096)   rcv = 4096
        if (snd == "")    snd = 64
        if (snd < 16)     snd = 16
        if (snd > 4096)   snd = 4096
        if (listeners == "") listeners = (onion == "1") ? 2 : 1
        fk = frame / 1024
        if (queue < 2 * fk) queue = 2 * fk
        tombs = 64 * rooms
        if (tombs < 65536) tombs = 65536
        kq = 2 * rcv + 2 * snd
        http_kb = 544 + (kq > 256 ? kq - 256 : 0)
        http_mb = listeners * http * http_kb / 1024
        worst = 57 + 1.4 * log_mb + conns * (queue + 3 * (fk + 8) + kq) / 1024 + tombs * 160 / 1048576 + http_mb
        n = substr(high, 1, length(high) - 1) + 0
        if (substr(high, length(high)) == "G") n *= 1024
        printf "  kept values allow about %d MiB at worst; MemoryHigh is %s\n", worst, high
        if (worst > n) {
          print  "  ************************************************************"
          print  "  WARNING: /etc/runa/runa.env allows more memory than MemoryHigh."
          print  "  Lower RUNA_MAX_CONNECTIONS or RUNA_MAX_TOTAL_LOG_MB there (see"
          print  "  deploy/runa.env), restart, and check worst_case_mib in the"
          print  "  server log: sudo journalctl -u runa | grep worst_case_mib"
          print  "  ************************************************************"
        }
      }' /etc/runa/runa.env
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
  PORT=$(grep -oP '^RUNA_BIND=.*:\K[0-9]+' /etc/runa/runa.env || echo 3000)
  LIVE=$(ss -Htn state established "( sport = :$PORT )" 2>/dev/null | wc -l | tr -d ' ')
  if [ "${LIVE:-0}" -gt 0 ]; then
    echo "$LIVE connection(s) open: each open room gets a restart countdown, the"
    echo "restart waits it out (RUNA_SHUTDOWN_GRACE_SECS, 60 s by default), and the"
    echo "rooms carry over to the new process. Not when this installs 0.6.0 over"
    echo "0.5.x: those rooms come back empty or not at all, and their documents are"
    echo "only in the open tabs (docs/DEPLOY.md, Upgrading from 0.5.x to 0.6.0)"
  else
    echo "no open connections; restarting straight away"
  fi
  sudo systemctl restart runa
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

$SSH "sudo journalctl -u runa --since '2 min ago' --no-pager | grep -o 'max_total_log_mib=[0-9]*' | tail -1" \
  | sed 's/^/  ceiling: /' || true

echo "  waiting for certificate issuance…"
for i in $(seq 1 30); do
  CODE="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "https://$HOST/" || true)"
  [ "$CODE" = "200" ] && break
  sleep 2
done
[ "${CODE:-}" = "200" ] || die "https://$HOST/ returned ${CODE:-no response} after 60s.
        Check: sudo journalctl -u caddy --since '5 min ago' | tail -30"
ok "https://$HOST/ serves 200"

VERSION="$(curl -s --max-time 5 "https://$HOST/version")"
echo "$VERSION" | grep -q "\"commit\":\"$COMMIT\"" \
  && ok "/version reports the deployed commit" \
  || warn "/version commit mismatch: $VERSION"
echo "$VERSION" | grep -q "\"bundle_sha256\":\"$BUNDLE_SHA\"" \
  && ok "/version reports the built bundle digest" \
  || warn "/version bundle mismatch: $VERSION"

LEAKED="$($SSH "curl -s -o /dev/null http://127.0.0.1:3000/ ; sudo journalctl -u caddy --since '60 sec ago' --no-pager | grep 'http.log.access' | grep -c remote_ip" || echo 0)"
[ "$LEAKED" = "0" ] \
  && ok "no client addresses in Caddy's logs" \
  || warn "$LEAKED access-log lines carried remote_ip — check the log directives"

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
