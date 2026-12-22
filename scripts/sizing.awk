# The most memory the server can be made to hold with the values in a kept
# runa.env, against the MemoryHigh a deploy is about to install:
#
#   awk -v high=2200M -v onion=1 -f scripts/sizing.awk /etc/runa/runa.env
#
# It repeats Config::worst_case_bytes (server/src/config.rs) and reads values
# the way systemd and the server do; server/tests/settings.rs runs both on the
# same files and fails if they differ. Plain awk: Ubuntu's is mawk.

function trim(s) { gsub(/^[ \t\r]+|[ \t\r]+$/, "", s); return s }

# A size as a systemd unit writes it, in MiB, or -1 if it is not one.
function mib(s,    n, u) {
  if (s == "infinity") return 1e12
  if (s !~ /^[0-9]+(\.[0-9]+)?[KMGT]?$/) return -1
  n = s + 0
  u = substr(s, length(s))
  if (u == "K") return n / 1024
  if (u == "M") return n
  if (u == "G") return n * 1024
  if (u == "T") return n * 1048576
  return n / 1048576
}

function clamp(n, lo, hi) { return n < lo ? lo : (n > hi ? hi : n) }

BEGIN {
  # The server's own defaults, which a value it cannot read falls back to.
  def["RUNA_MAX_TOTAL_LOG_MB"] = 512
  def["RUNA_MAX_CONNECTIONS"] = 1024
  def["RUNA_MAX_ROOMS"] = 512
  def["RUNA_MAX_QUEUE_KB"] = 4096
  def["RUNA_MAX_FRAME"] = 1048576
  def["RUNA_MAX_HTTP_CONNECTIONS"] = 128
  def["RUNA_SOCKET_RCVBUF_KB"] = 64
  def["RUNA_SOCKET_SNDBUF_KB"] = 64
  for (k in def) val[k] = def[k]
  listeners = (onion == "1") ? 2 : 1
}

{
  line = trim($0)
  eq = index(line, "=")
  if (line ~ /^[#;]/ || eq == 0) next
  key = trim(substr(line, 1, eq - 1))
  v = trim(substr(line, eq + 1))
  # systemd takes one pair of quotes off. A comment after a value is not a
  # comment to it: it stays part of the value.
  q = substr(v, 1, 1)
  if (length(v) > 1 && (q == "\"" || q == "\047") && substr(v, length(v)) == q)
    v = trim(substr(v, 2, length(v) - 2))
  if (key == "RUNA_ONION_BIND") listeners = (v != "" || onion == "1") ? 2 : 1
  if (!(key in def)) next
  # The last line that sets a name wins, a bad one included.
  if (v ~ /^\+?[0-9]+$/ && length(v) < 20) { val[key] = v + 0; delete bad[key] }
  else { val[key] = def[key]; bad[key] = 1 }
}

END {
  for (k in bad)
    printf "  WARNING: %s is not a plain whole number; the server ignores it and uses %d.\n", k, def[k]

  log_mb = val["RUNA_MAX_TOTAL_LOG_MB"]; if (log_mb < 1) log_mb = 1
  conns = val["RUNA_MAX_CONNECTIONS"];   if (conns < 1) conns = 1
  rooms = val["RUNA_MAX_ROOMS"];         if (rooms < 1) rooms = 1
  http = val["RUNA_MAX_HTTP_CONNECTIONS"]; if (http < 8) http = 8
  frame = clamp(val["RUNA_MAX_FRAME"], 1024, 8388608) / 1024
  rcv = clamp(val["RUNA_SOCKET_RCVBUF_KB"], 16, 4096)
  snd = clamp(val["RUNA_SOCKET_SNDBUF_KB"], 16, 4096)
  queue = val["RUNA_MAX_QUEUE_KB"];      if (queue < 2 * frame) queue = 2 * frame

  # KiB from here on. 25 MiB before anyone connects, 40 of limiter tables, 16
  # of file-reading threads' stacks.
  kernel = 2 * rcv + 2 * snd
  tombs = 64 * rooms;                    if (tombs < 65536) tombs = 65536
  worst = (25 + 40 + 16) * 1024
  # What history was measured to hold for each byte counted.
  worst += log_mb * 1024 * 2
  worst += conns * (queue + 4 * (frame + 8) + 2 * (frame + 24) + kernel)
  worst += tombs * 160 / 1024
  # Sockets of ended connections, as many as there are websockets.
  worst += conns * kernel
  worst += listeners * http * (544 + (kernel > 256 ? kernel - 256 : 0))
  worst = worst / 1024

  printf "  %s allows about %d MiB at worst; MemoryHigh is %s\n", FILENAME, worst, high
  cap = mib(high)
  if (cap < 0) {
    printf "  WARNING: MemoryHigh=%s is not a size this check can read, so nothing was compared.\n", high
  } else if (worst > cap) {
    print  "  ************************************************************"
    printf "  WARNING: %s allows more memory than MemoryHigh.\n", FILENAME
    print  "  Lower RUNA_MAX_CONNECTIONS or RUNA_MAX_TOTAL_LOG_MB there (see"
    print  "  deploy/runa.env) and restart, or deploy with a larger"
    print  "  RUNA_MEM_HIGH and RUNA_MEM_MAX if the box has the memory."
    print  "  ************************************************************"
  }
}
