# The half of deploy-oracle.sh that runs on the box, as functions. The deploy
# sends this file ahead of each step that needs it; it does nothing by itself.
# scripts/test-deploy.sh runs it against a scratch directory.
#
# One generation of the last working install is kept in /opt/runa.previous:
#
#   runa-server, runa.service, dist/   what `deploy-oracle.sh rollback` restores
#   runa.env     the settings as they were, for reference; never put back
#   FILES        the files that build brought itself
#   BUILD        "<commit> <bundle sha256>" of that build
#   FOR          the same, of the build that replaced it
#   PENDING      there from before a deploy changes anything until the new
#                build has answered. While it is there, this copy is the last
#                install known to work, and no later deploy overwrites it.

APP=${APP:-/opt/runa}
BIN=${BIN:-/usr/local/bin/runa-server}
UNIT=${UNIT:-/etc/systemd/system/runa.service}
ENV_FILE=${ENV_FILE:-/etc/runa/runa.env}
ONION_HOSTNAME=${ONION_HOSTNAME:-/var/lib/tor/runa/hostname}
PREV=$APP.previous
STAGED=$APP.staged

# "<commit> <bundle sha256>" as the running server reports them, or nothing.
running_build() {
  local port v commit
  port=$(sed -nE 's/^RUNA_BIND=.*:([0-9]+).*$/\1/p' "$ENV_FILE" 2>/dev/null | tail -1)
  v=$(curl -s --max-time 3 "http://127.0.0.1:${port:-3000}/version" 2>/dev/null || true)
  commit=$(printf '%s' "$v" | sed -nE 's/.*"commit":"([^"]*)".*/\1/p')
  if [ -n "$commit" ]; then
    echo "$commit $(printf '%s' "$v" | sed -nE 's/.*"bundle_sha256":"([^"]*)".*/\1/p')"
  fi
}

# The files under $1/dist, as dist/... paths. A ._name file is not part of any
# bundle: it is what a bundle packed on a Mac left behind up to 0.5.6.
dist_files() { (cd "$1" && find dist -type f ! -name '._*'); }

# The files install $1 brought itself, as dist/... paths. An install from
# before FILES existed never held anyone else's.
own_files() {
  if [ -f "$1/FILES" ]; then grep -v '/\._[^/]*$' "$1/FILES" || true; else dist_files "$1"; fi
}

# Copy the files listed in $3 from install $1 to install $2.
copy_files() {
  if [ -s "$3" ]; then
    sudo tar -cf - -C "$1" -T "$3" | sudo tar -xf - -C "$2" --no-same-owner
  fi
}

# Serve install $1's hashed files beside those of install $2, never over them.
# A page loads its later chunks (the PDF export, a preview worker, language
# files) by the names its own build gave them, and it can outlive that build:
# for the minute of the restart countdown, and after it with a ticket. Only
# the files $1 brought itself go across, so they last one generation. With a
# third argument all of them do, which a rollback wants.
carry_assets() {
  local list
  [ -d "$1/dist/assets" ] || return 0
  list=$(mktemp)
  { if [ -n "${3:-}" ]; then dist_files "$1"; else own_files "$1"; fi; } \
    | while IFS= read -r f; do
        case "$f" in dist/assets/*) [ -e "$2/$f" ] || printf '%s\n' "$f" ;; esac
      done > "$list"
  copy_files "$1" "$2" "$list"
  echo "kept $(wc -l < "$list" | tr -d ' ') hashed file(s) of the other build for pages still open on it"
  rm -f "$list"
}

# Keep what is installed now, before anything overwrites it. $1 is the build
# about to replace it.
keep_previous() {
  local kept="" next=$PREV.new list
  if [ -f "$PREV/FOR" ]; then kept=$(cat "$PREV/FOR"); fi
  # A deploy whose connection dropped after a good restart never said so.
  if [ -e "$PREV/PENDING" ] && [ "$(running_build)" = "$kept" ]; then
    sudo rm -f "$PREV/PENDING"
  fi
  if [ -e "$PREV/PENDING" ]; then
    echo "the last deploy never came up, so the copy from before it stays: $(cat "$PREV/BUILD")"
    echo "$1" | sudo tee "$PREV/FOR" >/dev/null
    return 0
  fi
  if [ "$kept" = "$1" ]; then
    echo "this build was installed before, so the copy from before it stays: $(cat "$PREV/BUILD")"
    sudo touch "$PREV/PENDING"
    return 0
  fi
  if ! [ -f "$BIN" ] || ! [ -f "$UNIT" ] || ! [ -f "$APP/dist/index.html" ]; then
    echo "no complete install here yet, so there is nothing to keep for a rollback"
    return 0
  fi
  sudo rm -rf "$next"
  sudo mkdir -p "$next"
  list=$(mktemp)
  own_files "$APP" > "$list"
  copy_files "$APP" "$next" "$list"
  sudo install -m 644 "$list" "$next/FILES"
  rm -f "$list"
  sudo cp -p "$BIN" "$next/runa-server"
  sudo cp -p "$UNIT" "$next/runa.service"
  if [ -f "$ENV_FILE" ]; then sudo cp -p "$ENV_FILE" "$next/runa.env"; fi
  # Releases up to 0.5.6 installed no BUILD, but the running one can be asked.
  if [ -f "$APP/BUILD" ]; then
    sudo cp "$APP/BUILD" "$next/BUILD"
  else
    { running_build; echo "unknown unknown"; } | sed -n 1p | sudo tee "$next/BUILD" >/dev/null
  fi
  echo "$1" | sudo tee "$next/FOR" >/dev/null
  sudo touch "$next/PENDING"
  sudo chmod -R a+rX "$next"
  sudo rm -rf "$PREV"
  sudo mv "$next" "$PREV"
  echo "kept the installed build in $PREV: $(cat "$PREV/BUILD")"
}

# Unpack the bundle in tarball $1, of build $2, beside the live one, so a
# half-extracted archive is never served.
stage_bundle() {
  sudo rm -rf "$STAGED"
  sudo mkdir -p "$STAGED"
  sudo tar -xzf "$1" -C "$STAGED" --no-same-owner
  if ! [ -f "$STAGED/dist/index.html" ]; then echo "no index.html in $1" >&2; return 1; fi
  sudo find "$STAGED/dist" -name '._*' -type f -delete
  dist_files "$STAGED" | sudo tee "$STAGED/FILES" >/dev/null
  echo "$2" | sudo tee "$STAGED/BUILD" >/dev/null
  # From the kept copy rather than the live one: when this build is deployed
  # a second time, the live one is this build and the pages to look after are
  # still those of the one before.
  carry_assets "$PREV" "$STAGED"
  # DynamicUser=yes means an unpredictable UID that needs world-readable assets.
  sudo chmod -R a+rX "$STAGED"
}

# Put binary $1 and the staged bundle in place and restart at once. The
# stopping process goes on serving its own page, read at its start, over the
# new files for as long as the countdown lasts, which is why they carry the
# old ones. Not stop, swap and start: a connection that drops during the
# countdown would then leave the service down.
swap_and_restart() {
  sudo install -m 755 "$1" "$BIN.new"
  sudo rm -rf "$APP.old"
  sudo mv -f "$BIN.new" "$BIN"
  if [ -d "$APP" ]; then sudo mv "$APP" "$APP.old"; fi
  sudo mv "$STAGED" "$APP"
  sudo systemctl restart runa || echo "systemctl restart runa failed" >&2
  sudo rm -rf "$APP.old"
}

# Wait until the running server says it is build $1. `systemctl restart`
# returns before the server has bound its port, and succeeds even if it then
# exits.
await_build() {
  local now=""
  for _ in $(seq 1 "${AWAIT_SECS:-30}"); do
    now=$(running_build)
    if [ -n "$now" ] && { [ "$now" = "$1" ] || [ "${1%% *}" = unknown ]; }; then
      if [ -e "$PREV/PENDING" ]; then sudo rm -f "$PREV/PENDING"; fi
      echo "the server is up and reports commit ${now%% *}"
      return 0
    fi
    sleep 1
  done
  echo "the server does not report the build just installed (it says: ${now:-nothing})" >&2
  sudo journalctl -u runa -n 20 --no-pager -o cat >&2 || true
  return 1
}

# Put the kept install back: its binary, its bundle and its unit. runa.env,
# restart.env, tor's files and the TCP sysctls stay as they are. The kept copy
# stays too, so running this twice is harmless.
rollback_previous() {
  local f list build
  for f in runa-server runa.service BUILD FILES dist/index.html; do
    if ! [ -f "$PREV/$f" ]; then
      echo "$PREV has no $f, so there is no complete install to go back to" >&2
      return 1
    fi
  done
  build=$(cat "$PREV/BUILD")
  echo "going back to $build"
  sudo rm -rf "$STAGED"
  sudo mkdir -p "$STAGED"
  copy_files "$PREV" "$STAGED" "$PREV/FILES"
  sudo cp "$PREV/FILES" "$PREV/BUILD" "$STAGED/"
  # Pages opened on the version being left may outlive it as well.
  carry_assets "$APP" "$STAGED" all
  sudo chmod -R a+rX "$STAGED"
  sudo install -m 644 "$PREV/runa.service" "$UNIT"
  sudo systemctl daemon-reload
  sudo systemctl enable runa >/dev/null 2>&1 || true
  swap_and_restart "$PREV/runa-server"
  await_build "$build"
}

# Open connections on the clearnet port, and the onion one if there is one.
open_connections() {
  local ports
  ports=$(sed -nE 's/^RUNA_(ONION_)?BIND=.*:([0-9]+).*$/sport = :\2/p' "$ENV_FILE" | paste -s -d'|' - | sed 's/|/ or /g')
  ss -Htn state established "( ${ports:-sport = :3000} )" 2>/dev/null | wc -l | tr -d ' '
}

# When tor was last started, as an id that changes every time.
tor_start_id() { systemctl show -p InvocationID --value tor@default 2>/dev/null || true; }

await_onion_address() {
  for _ in $(seq 1 "${AWAIT_SECS:-30}"); do
    if sudo test -s "$ONION_HOSTNAME"; then return 0; fi
    sleep 1
  done
  return 1
}

# Bring tor to the configuration on disk; $1 is 1 if that changed. A restart
# closes every circuit, and with them every onion visitor's connection,
# seconds before RUNA counts down and hands out its tickets, so a room with
# only onion visitors in it was lost at every deploy. A reload keeps circuits.
tor_apply() {
  if ! sudo systemctl is-active --quiet tor@default; then
    sudo systemctl restart tor@default
    echo "  tor started"
  elif [ "$1" = 1 ]; then
    sudo systemctl reload tor@default || sudo systemctl restart tor@default
    echo "  tor's configuration changed; reloaded it, which keeps open circuits"
  else
    echo "  tor's configuration has not changed; leaving tor running"
  fi
  if await_onion_address; then return 0; fi
  sudo systemctl restart tor@default
  if await_onion_address; then return 0; fi
  echo "  tor did not create the onion address; check: sudo journalctl -u tor@default" >&2
  return 1
}

# If tor has been started again since id $1 (an upgrade of its package does
# that by itself), wait for the onion service to answer through tor, so the
# pages that lost their connection are back in their rooms before RUNA
# restarts and hands out tickets.
let_onion_visitors_back() {
  local addr
  if [ -z "$1" ] || [ "$(tor_start_id)" = "$1" ]; then return 0; fi
  if ! grep -q '^RUNA_ONION_BIND=' "$ENV_FILE" 2>/dev/null || [ -z "$(running_build)" ]; then return 0; fi
  addr=$(sudo cat "$ONION_HOSTNAME")
  echo "  tor was restarted, which closed every onion visitor's connection. Waiting a few"
  echo "  minutes at most for the onion service to answer again before going on"
  for _ in $(seq 1 18); do
    if curl -s --max-time 10 --socks5-hostname 127.0.0.1:9050 "http://$addr/version" 2>/dev/null \
        | grep '"commit"' >/dev/null; then
      # A page tries again at most every 20 seconds.
      sleep "${PAGE_RETRY_SECS:-25}"
      echo "  it answers again"
      return 0
    fi
    sleep "${ONION_POLL_SECS:-5}"
  done
  echo "  WARNING: it did not answer in time. Onion visitors may lose the rooms they have open." >&2
}

# How many of Caddy's recent access-log lines for host $1 carry a client
# address. Fails when the journal cannot be read, which is not the same as 0.
address_lines() {
  local log
  log=$(sudo journalctl -u caddy --since '5 min ago' --no-pager -o cat) || return 1
  printf '%s\n' "$log" | awk -v host="\"host\":\"$1\"" '
    { gsub(/": "/, "\":\"") }
    /http\.log\.access/ && index($0, host) && /"(remote_ip|client_ip)"/ { n++ }
    END { print n + 0 }'
}
