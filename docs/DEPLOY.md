# Deploying RÚNA

This is the path for a small VM shared with other services. It is what the
`scripts/deploy-oracle.sh` script automates; read this once, then use the
script. Despite its name the script is not tied to Oracle Cloud: any Ubuntu
VM you can SSH into with `sudo` will do.

## Two supported paths

| | Command | Needs on the box |
|---|---|---|
| **Docker**: own image, own namespace, nothing else installed | `./scripts/deploy-docker.sh` | Docker |
| **systemd**: no daemon added, tighter syscall confinement | `./scripts/deploy-oracle.sh` | rustup |

Both bind to loopback and sit behind the same reverse proxy. Neither is
obviously better; they isolate different things.

**Docker** keeps RÚNA's filesystem, processes and toolchain entirely separate
from whatever else the box runs, and `docker rm -f runa` leaves nothing
behind. The honest cost is that installing Docker adds a root daemon and
rewrites `iptables`. That is a real change to a shared machine, and it is why
the deploy publishes to `127.0.0.1:3000` rather than `0.0.0.0:3000`: bound
to loopback, the container is unreachable from outside whatever happens to
the firewall rules.

**systemd** adds no daemon and confines the process more tightly than a
default container does: `DynamicUser=yes`, an empty capability bounding set,
a syscall filter, `ProtectSystem=strict`. The cost is a Rust toolchain on the
box and a build that competes for CPU with whatever else runs there.

Pick Docker for operational isolation, systemd for process confinement.

## What you need

- A domain pointed at the box with an **unproxied** A record.
- A reverse proxy terminating TLS. The browser refuses `ws://` on anything
  but loopback, so without TLS the editor will not connect at all.
- SSH access with `sudo`.
- Rust on the box (`rustup`), **and a C toolchain**, because `rustc` shells out to
  `cc` as its linker driver, and Ubuntu Minimal images ship without one:
  `sudo apt install -y build-essential`. No dependency compiles C code; this
  is only needed for the final link.
- Node on your **local** machine. The box never needs Node: the frontend is
  built locally and shipped as static files.

The deploy script checks both before shipping anything, because otherwise a
missing linker surfaces at the end of a build that takes 10-20 minutes on a
small instance.

## The one command

```sh
RUNA_HOST=runa.example.com RUNA_BOX_IP=203.0.113.10 ./scripts/deploy-oracle.sh
```

`RUNA_HOST` and `RUNA_BOX_IP` are **required**: there is deliberately no
default, because the obvious default is whatever host you set up first, and
deploying onto the wrong machine is not an error you want to make quietly.

Re-run it to ship an update; it is idempotent. Other knobs:

| Variable | Default | |
|---|---|---|
| `RUNA_SSH_USER` | `ubuntu` | |
| `RUNA_SSH_KEY` | `~/.ssh/id_ed25519` | |
| `RUNA_MEM_MAX` / `RUNA_MEM_HIGH` | `2560M` / `2200M` | cgroup caps |
| `RUNA_LOG_MB` | `256` | retained ciphertext, all rooms |
| `RUNA_ROOMS` / `RUNA_PEERS` | `512` / `32` | |
| `RUNA_CONNS` / `RUNA_QUEUE_KB` | `168` / `2048` | the queue is never less than 2048 |
| `RUNA_NEIGHBOUR_URL` | *(unset)* | a service to health-check afterwards |
| `RUNA_SKIP_WEB_BUILD` | `0` | `1` ships the `web/dist` you already built instead of rebuilding it |
| `RUNA_ONION` | `0` | `1` also serves RÚNA as a Tor onion service: see [Onion service](#onion-service) |

The memory knobs have to move together, and on a first deploy they do: the
script writes the `RUNA_MAX_*` values into `/etc/runa/runa.env` and
`MemoryMax`/`MemoryHigh` into the unit from the same invocation. After that it
rewrites only the unit and leaves `runa.env` as you have it, so
`RUNA_LOG_MB`, `RUNA_ROOMS`, `RUNA_PEERS`, `RUNA_CONNS` and `RUNA_QUEUE_KB` do
nothing on a redeploy and the two can drift apart. The script adds up what the
kept file allows and warns if that is over `MemoryHigh`.

It refuses to run on a dirty working tree. `git archive` ships the committed
tree, so uncommitted work would be silently left behind. The script makes
that a hard error rather than a surprise in production.

### What it does

| Step | |
|---|---|
| 1 | Preflight: ssh reachable, tree clean, DNS resolves to the box **unproxied** |
| 2 | `npm ci && npm run build` locally |
| 3 | Bundle digest, computed the way `release.yml` computes it |
| 4 | `git archive` the commit; tar the bundle; `scp` both |
| 5 | Build on the box with `--locked`, niced, stamping commit + digest into the binary. With `RUNA_ONION=1`, set up tor |
| 6 | Keep a copy of the installed version, stage the new bundle beside the live one, install the unit, cap the kernel's TCP buffer autotuning at 1 MB box-wide (`/etc/sysctl.d/60-runa-tcp.conf`, see Sizing), then swap the binary and the bundle in and restart, and wait until the server reports the new build |
| 7 | Append the Caddy vhost if it is not there yet (built and validated beside the live Caddyfile, then renamed over it); an existing vhost is left alone, with a notice if it differs from the shipped copy; if Caddy comes from its official apt repository, add that origin to unattended-upgrades (`/etc/apt/apt.conf.d/52runa-caddy`) |
| 8 | Verify: loopback bind, HTTPS 200, `/version` names this commit and bundle (the script fails if not), no client IPs in Caddy's log for this host, other sites still healthy |

Step 7 never edits another site's configuration, and never edits a RÚNA
vhost that is already there. On the first deploy it builds the new Caddyfile
beside the live one, validates it, and only then renames it into place, so a
failure leaves the live file as it was, because a broken Caddyfile would take
TLS down for every site on the box. It keeps a backup in case the reload
goes wrong.

The old server goes on serving its page for as long as the restart countdown
lasts, and tabs that come through the restart keep running the old page. Both
still ask for that version's files, so the deploy serves the previous version's
hashed files beside the new ones, and drops them at the deploy after.

### Going back a version

```sh
RUNA_HOST=runa.example.com RUNA_BOX_IP=203.0.113.10 ./scripts/deploy-oracle.sh rollback
```

Before a deploy changes anything it keeps the installed binary, bundle and unit
in `/opt/runa.previous`, with a copy of `runa.env` for reference. `rollback`
puts the first three back and restarts, which takes as long as the restart
countdown. It is a restart like any other, so rooms are handed over if both
versions can do that.

- One version is kept, the last one that is known to have worked. If a deploy
  fails to come up, the copy from before it stays, whatever you deploy next.
  Deploying the same commit again doesn't replace it either.
- `runa.env`, `restart.env`, tor's configuration, the Caddy vhost and the TCP
  sysctls stay as they are. The unit comes back with its old `MemoryHigh` and
  `MemoryMax`, so if you had raised them for the new version, check
  `worst_case_mib` against them afterwards.
- Running it twice is harmless. To go forward again, deploy.
- The first deploy that keeps a copy is the one that installs 0.6.0, and what
  it keeps is the version you had before.

## Upgrading from 0.5.x to 0.6.0

Rooms that are open when you install 0.6.0 may not carry over, this one
time, and their documents survive only in the tabs that were open in them.
Two things cause it:

- 0.6.0 turns away every page of 0.5.0 to 0.5.6 (PROTOCOL.md, 4016 and 4004),
  and a room brought back by a restart ticket comes back empty, to be filled
  again from its members' own copies. Those copies are in the pages it turns
  away, so a room that carries over comes back empty.
- The restart that installs 0.6.0 is run by the 0.5.6 process that is
  stopping, which still has the handover flaws 0.6.0 fixes: a page that
  reconnects in the stopping process's last seconds can join it, drop its
  ticket, and then be told by the new process that the room is gone, which
  takes the text off its screen.

So deploy at a quiet hour, and tell the people who use the server
beforehand to copy each open document out (the whole document, and the
room's link), then after the upgrade reload, and have one person paste it
back into the room, or into a new room if the old one is gone. One person:
every paste is kept, so two pastes show the text twice. A tab still open from
0.2.0 to 0.4.0 is not turned away, since nothing in the way it joins tells the
server its age, but it can't vote on a removal or take a new key, so reload it
too. Tabs from 0.5.0 to 0.5.5 keep counting an idle room's time while they are turned away and
clear themselves when it runs out, so this should not wait. The changelog's
upgrade note says the same for the people using the rooms. From 0.6.0 on, a
restart runs under the fixed handover and rooms carry over as described in
"After it is live" below.

A settings file kept from 0.5.x needs three lines changed before this deploy
(see [Sizing](#sizing)). If 0.6.0 misbehaves on the box, `deploy-oracle.sh
rollback` puts 0.5.6 back (see [Going back a version](#going-back-a-version)).
Rooms opened on 0.6.0 may not survive that, and tabs opened on it need a
reload.

## Sizing

`deploy/runa.env` carries the limits; `deploy/runa.service` carries
`MemoryMax`. **They must move together.** Rooms live only in RAM, so the
worst case is whatever you configure:

```
peak ≈ 25 MB baseline
     + 40 MB rate-limiter tables, every one full
     + 16 MB stacks of the eight threads that read files
     + 2 × RUNA_MAX_TOTAL_LOG_MB         (history, and the allocator's holes in it)
     + RUNA_MAX_CONNECTIONS × (RUNA_MAX_QUEUE_KB
                               + 4 × (RUNA_MAX_FRAME + 8 KB) + 2 × (RUNA_MAX_FRAME + 24 KB)
                               + 2 × RUNA_SOCKET_RCVBUF_KB + 2 × RUNA_SOCKET_SNDBUF_KB)
     + 160 B × max(64 × RUNA_MAX_ROOMS, 65,536)   (records of ended rooms)
     + 544 KB × RUNA_MAX_HTTP_CONNECTIONS × listeners   (HTTP connections)
     + RUNA_MAX_CONNECTIONS × (2 × RUNA_SOCKET_RCVBUF_KB + 2 × RUNA_SOCKET_SNDBUF_KB)
                                         (sockets of ended connections)
```

The history budget counts what an entry costs, 176 bytes beside its frame for
its record and its allocations, and the sum counts the whole budget twice. The
second half is for memory the allocator can't use again. The server makes each
history entry just before the copies of it that go to the room's members.
Members who stop reading keep those copies waiting, and once they read on, every
entry is left with a hole behind it that a slightly larger frame doesn't fit
into. In a test on Linux with the shipped unit, 382 MB of history held 737 MB
that way, and 202 MB sent from one address held 423 MB. The server locks its
memory, so it can't hand even the empty pages back. This sum used to allow 5%.
Two times is what I measured and I haven't shown that nothing does worse: the
same pattern run against the allocator alone, with no network limits in the way,
went to four times. That is one reason the unit's caps sit above the sum.

The thread stacks are there because the server locks its memory, so a thread's whole stack is resident
from the start.

Two things in the connection term are easy to miss. The queue is never less
than twice `RUNA_MAX_FRAME`, whatever `RUNA_MAX_QUEUE_KB` says, so at the
default 1 MiB frame anything under 2048 is really 2048. And beside the queue
the websocket layer keeps three buffers of its own for each connection: one
it reads into, one it assembles a fragmented message in, and one it writes
from. They grow by doubling and never shrink, so each counts twice the most it
is asked to hold: the first two a frame and 8 KB, which is the largest message
the server lets in, and the third a frame and 24 KB, which is where the server
caps unsent output, its answers to a client's pings included. A test that
fills all three holds them to that figure. With the queue and the kernel's
buffers, one websocket counts 8.3 MB at the shipped settings.

A joined connection that completes no message for
three minutes is closed with 4015 (the page sends a presence update every 10
seconds and pings every 15), and one that has not taken a frame the server
is writing to it within three minutes is dropped without a close frame, so
nobody holds those bytes
for long without using the connection. While it is open, they count. A
message the room's sending budget holds back takes the place of the one being
assembled rather than adding to it: while it waits, nothing more is
read from that connection. In a local
test, 64 connections each keeping 1 MiB messages held back peaked at
154 MB, about 2.4 MB each, well under what the formula gives them.

While a message is held, though, the peer can go on sending, and the kernel
queues what it sends in the socket's receive buffer, which nothing in the
process counts. Linux grows that buffer on its own up to `tcp_rmem` max,
6 MB by default, and in a test on Linux 184 websockets held this way took
about 300 MB of kernel memory and pushed the whole box's TCP memory to its
hard limit, which starves every other TCP socket on the host. RÚNA now sets
a fixed receive buffer on both listening sockets, `RUNA_SOCKET_RCVBUF_KB`
(64 by default), which every connection inherits and which stops the kernel
growing it; Linux keeps twice the value for its own bookkeeping, so each
websocket counts `2 × RUNA_SOCKET_RCVBUF_KB` more. The same test then held
18 MB. A larger setting buys nothing on loopback, where Caddy and tor
connect from: in the same test 64 KB, 256 KB and 2 MB moved the same
traffic (Linux also caps a setting at `net.core.rmem_max`, 208 KB by
default, so 256 KB and 2 MB both became 416 KB).

The fixed buffer does cap a connection's uploads at about the buffer divided by
the round trip: in a test with added delay, 64 KB gave 4.1 MB/s at 20 ms, 1.6
MB/s at 50 ms and 0.82 MB/s at 100 ms. That is plenty where the proxy is on the
same host (Caddy, tor, Docker behind a local proxy) or in the same region, and
too little where it is not, or where clients connect directly: a connection may
send 1 MiB a second, and a page sending a whole document after a restore can
fall behind its 10 s acknowledgement wait. There, set `RUNA_SOCKET_RCVBUF_KB` to
at least 2 MiB/s times the round trip, about 200 at 100 ms, and raise
`net.core.rmem_max` to match, since Linux caps a larger request at it.

The same holds on the way out. A reader that is slow to take what RÚNA
sends, or a proxy whose own buffers are full because its client is slow,
leaves RÚNA's writes queued in the kernel, and with the send buffer left to
autotune, 128 such websockets held 53 to 80 MB there in a test on Linux.
RÚNA sets a fixed send buffer too, `RUNA_SOCKET_SNDBUF_KB` (64 by default),
and the same test then held 16 MB, exactly 128 times 128 KB, while moving as
much traffic as before; each websocket counts `2 × RUNA_SOCKET_SNDBUF_KB`.
Above 64 KB each, the two buffers also raise the HTTP term below by their
excess.

The fixed send buffer caps downloads and relays to a distant peer the same
way the receive buffer caps uploads, so `RUNA_SOCKET_SNDBUF_KB` follows the
same rule: at least 2 MiB/s times the round trip to the proxy, about 200 at
100 ms, with `net.core.wmem_max` allowing it (the 1 MB drop-in below allows
up to 512). With the default 64 KB and a proxy that is not on the same host
or in the same region, or clients connecting directly, a 3.3 MB bundle took
3.1 s at 100 ms and 5.8 s at 200 ms, against 0.7 s and 1.3 s autotuned, and a
websocket at 200 ms is fed only about 0.57 MB/s, under the 1 MiB/s a room may
send. A member on such a path in a busy room falls behind until the queue
overflows and the server drops them. On loopback it makes no difference.
Both buffers raise the memory formula by twice the excess per websocket, so
recheck the total after changing either.

The proxy's own sockets are not RÚNA's to size, so the oracle deploy caps
the kernel's autotuning for every socket on the box, in
`/etc/sysctl.d/60-runa-tcp.conf`: `net.ipv4.tcp_rmem` and `tcp_wmem` at most
1 MB, and `net.core.rmem_max` and `wmem_max` 1 MB, against Ubuntu's 6 MB,
4 MB and 208 KB. That makes it take many more of Caddy's and tor's connections
to slow clients to reach the box's TCP memory limit, which stops every TCP
socket on the host. It leaves loopback untouched (13.6 GB/s in the test above) and
an autotuned connection at 7 MB/s at a 100 ms round trip and 2.2 MB/s at
300 ms, against 30 and 3.8 without the cap, well above what a visitor's
page needs. The default 208 KB of `rmem_max` would otherwise also cap a
larger `RUNA_SOCKET_RCVBUF_KB`; 1 MB lets it reach 512.

The cap applies to every service on the box, not only RÚNA, Caddy and tor. A
file in `/etc/sysctl.d` that sorts after `60-` and sets the same keys would
override it at boot, so after a reboot check with `sysctl net.ipv4.tcp_rmem
net.ipv4.tcp_wmem net.core.rmem_max net.core.wmem_max` that each ends in
1048576. Before its first write the deploy saves the box's own values to
`/etc/runa/sysctl-tcp.before` (root, mode 0600). To undo the cap, delete the
drop-in and put the saved values back; deleting the file and running
`sysctl --system` is not enough, because Ubuntu's kernel computes these
defaults at boot and no file names them, so the cap stays until a reboot:

```
sudo rm /etc/sysctl.d/60-runa-tcp.conf
sudo sysctl -q -p /etc/runa/sysctl-tcp.before
```

(Rebooting after the `rm` also works.) The next deploy puts the cap back, and
the script has no switch to leave it out. Stock Ubuntu's values are `tcp_rmem
4096 131072 6291456`, `tcp_wmem 4096 16384 4194304`, `rmem_max 212992` and
`wmem_max 212992`; the box's own may differ, which is why the file is saved.

The cap alone doesn't stop someone who means it. Caddy sets no limit on how long
a client may take to read an answer or how many connections one may open, and
RÚNA can't see either. On a 4 GB box I measured 1.3 MB of kernel memory for each
connection that asked for the editor and never read it, against 352 MB for the
whole host, so about 280 connections from one address were enough. If the box
faces the internet directly, limit connections per address in its firewall. This
is what mine has, before the rule that accepts port 443, with the send cap at
256 KB in a drop-in that sorts after `60-`:

```
-A INPUT -p tcp --syn --dport 443 -m connlimit --connlimit-above 96 --connlimit-mask 32 -j REJECT --reject-with tcp-reset
```

With both, 120 such connections from one address got 96 places and 32 MB. An
office behind one address shares those 96.

`RUNA_MAX_CONFIG_BLOB` (4096 bytes by default) is the most encrypted room
settings a room may keep for its life. The server holds it to 32768 at most:
a room's restart ticket carries its settings inside two layers of base64, a
ticket over 64 KiB is refused, and above about 36 KiB a room's ticket would
never open, so the room would end at every restart.

The term before the HTTP one is the record the server keeps of every room it ends, for
fifteen minutes, so a restart ticket cannot bring the room back. Live rooms
and records together are capped at 64 for each room `RUNA_MAX_ROOMS` allows,
and never fewer than 65,536; at the cap a new room is refused rather than a
record forgotten early. At the shipped values that is about 10 MB.

The HTTP term is for connections that have not become websockets: page
loads, `/api` requests, and a client that asked for something and is slow to
take it, or never takes it. Each listener holds at most
`RUNA_MAX_HTTP_CONNECTIONS` of them, so `listeners` is 2 with the onion
service on and 1 without. The 544 KB comes from a measurement on Linux with
128 held connections charged to their own cgroup: about 240 KB of the
process for a download nobody reads (hyper's buffers, the file's 64 KiB
read buffer, the task), counted as 256 KB; up to about 100 KB of kernel send
and receive buffers when requests are pushed at a connection that is not
reading, counted at what the two fixed 64 KB buffers allow, 256 KB; and
32 KB for the idle connection a proxy may keep beside each place (18 KB
measured). RÚNA holds the unsent part of each answer to 32 KiB with
`TCP_NOTSENT_LOWAT`; without it, 128 held downloads pinned 313 MiB of socket
memory.

The last term is for connections that have already ended. When the server closes
a connection whose client has not taken everything yet, the kernel keeps the
socket and what is left in it, and offers it to the client for over five
minutes. In a test on Linux, members who stopped reading, were dropped and
joined again left 10,850 such sockets and 425 MB behind in five minutes, and
nothing counted them. The server now gives such a client up to 30 seconds
without taking a byte, and two minutes in all, and then resets the connection,
which frees the memory at once, and the same test holds 8 MB. That is long enough for someone on a slow link
to get the last thing they were sent, which may be the new link of their room or
the ticket that brings it back after a restart. At most as many sockets as
`RUNA_MAX_CONNECTIONS` wait like this at once, over both listeners, so a restart
can close every websocket at the same moment. When there are more, the client
that holds the most of them loses the one that has gone longest without taking
anything. A server that is stopping waits up to three seconds for them.

The shipped values, 256 MB of history, 168 concurrent websockets (42 from one
address, and 84 from all the clients of one IPv6 /48 or from all Tor visitors
together) and 128 HTTP places on each of two listeners, work out to 2180 MB.
That leaves 20 MB under `MemoryHigh=2200M` and 380 MB under the
`MemoryMax=2560M` cap for what the formula does not model. Without the onion
service it is 2112 MB. On a box that can only spare 2 GB,
`RUNA_MAX_CONNECTIONS=112` and `RUNA_MAX_CONNS_PER_IP=28` come to 1699 MB, which
fits `RUNA_MEM_HIGH=1700M RUNA_MEM_MAX=2G`.

**A box set up before 0.6.0 needs three lines changed by hand.** Every release
from 0.5.0 to 0.5.6 shipped 700 MB of history, 512 websockets and 64 from one
address. That really comes to 6019 MB with the onion service on, or 5951
without, and a redeploy keeps an existing `/etc/runa/runa.env`. Set these there
before you deploy 0.6.0:

```
RUNA_MAX_TOTAL_LOG_MB=256
RUNA_MAX_CONNECTIONS=168
RUNA_MAX_CONNS_PER_IP=42
```

The connections alone are not enough: with 700 MB of history left in, it is
still 3068 MB. The deploy works out what the kept file allows and prints a
warning if it is over `MemoryHigh`, or if it holds a value the server can't read.

The server prints its own figure for whatever it was given at boot, as
`worst_case_mib` in its resource ceiling line, and logs an error if that is
over the memory limit it runs under. `MemoryHigh` makes the kernel reclaim and
throttle before the cap kills anything, which matters: a throttled RÚNA
recovers, a killed one has destroyed every live document.

Write comments in `runa.env` on lines of their own. systemd passes a comment
after a value on as part of the value, and the server then logs an error that
names the variable and uses its default, which for `RUNA_MAX_CONNECTIONS` is
1024.

To resize, edit `/etc/runa/runa.env`, then deploy again with `RUNA_MEM_HIGH`
and `RUNA_MEM_MAX` set to match. A redeploy never overwrites `runa.env` once it
exists, but it always rewrites the unit, so a cap edited into the unit by hand
is gone after the next one.

### Sending limits

Each connection may send `RUNA_BYTE_RATE` bytes a second (1 MiB by default), and
all of one room's connections together may send `RUNA_ROOM_BYTE_RATE` (also 1
MiB by default, never less than one connection's rate). The room's burst is at
most half of a member's queue, because the server drops a member whose queue is
full and keeps the other half of it for edits. The shipped
`RUNA_MAX_QUEUE_KB=2048` is two 1 MiB frames, the least the server allows, so
there the room's burst is one frame. Raising `RUNA_ROOM_BYTE_RATE` lets busy
rooms move faster, but every member then has to keep up with that rate to stay
in the room. The room's budget never closes a connection: a frame over it waits
its turn, and so does a join, which pays for the join and leave notices every
member receives. Waiting frames are shared out evenly between client addresses,
so behind Caddy `RUNA_TRUSTED_PROXY=1` matters here too: without it every
visitor is one address. However others behave, a frame waits a bounded time for
its turn: 77 seconds at most with the shipped settings and 32 people
(PROTOCOL.md has the arithmetic). The page allows a waiting frame two minutes,
so the server caps `RUNA_MAX_PEERS` at what keeps that wait under 100 seconds:
41 people at the defaults. For bigger rooms raise `RUNA_ROOM_BYTE_RATE` or lower
`RUNA_MAX_FRAME`. When that lowers the `RUNA_MAX_PEERS` you set, the server logs
a warning at startup with the value you set and the one it uses (`journalctl -u
runa | grep 'RUNA_MAX_PEERS lowered'`). Details are in PROTOCOL.md, "Flow
limits".

Two variables must stay unset in production:

- `RUNA_ALLOW_INSECURE`: it was meant to permit plain `ws://`, but all it does
  is log a warning. The page itself refuses `ws://` on any address but loopback,
  whatever this is set to, so put TLS in front instead.
- `RUNA_ALLOW_CEILING_OPTOUT` lets any anonymous caller create a room that
  never expires, which is a permanent memory reservation.

## HTTP limits

RÚNA holds every HTTP connection to these limits itself, on the clearnet
listener and the onion listener alike. The first six are fixed in the binary;
the last three can be set in `runa.env`:

| Limit | Value | What happens past it |
|---|---|---|
| Time to send a request's headers | 10 s | the connection is closed |
| Time a kept-alive connection may sit idle between requests | 10 s | the connection is closed |
| Size of a request's headers | 16 KiB | `431`, and the connection is closed |
| Size of a request body | 80 KiB | `413` |
| Time for an `/api` request's body to arrive and its answer to be ready, once its headers are in | 10 s | `408` |
| Time open HTTP connections get to finish when the service stops | 10 s | the process exits anyway |
| Time a write may wait with nothing going out (`RUNA_HTTP_WRITE_STALL_SECS`) | 30 s | the connection is dropped |
| HTTP connections each listener serves at once (`RUNA_MAX_HTTP_CONNECTIONS`), or behind a proxy requests in flight | 128 | the oldest connection of the client holding the most is closed to make room, if that client holds at least two more than the newcomer's; otherwise the newcomer is closed, or behind a proxy answered `429` |
| HTTP connections one client may hold on a listener (`RUNA_MAX_HTTP_CONNS_PER_IP`) | 64 | a new connection is closed at once, or behind a proxy the request is answered `429` |

The write limit counts time without progress, not the length of a download.
RÚNA sets `TCP_NOTSENT_LOWAT` to 32 KiB on every HTTP socket, so a write
moves again once the kernel has sent most of what it was given. Without it,
Linux woke the writer only after a third of the socket's send buffer had
drained, which on loopback (Caddy and the Tor daemon both reach RÚNA over
loopback) is about 870 KB, and a visitor reading steadily below about
29 KB/s was cut while fetching the 3.3 MB editor bundle. With it, readers of
the bundle at 10, 20 and 30 KB/s all finished on Linux with no cuts. On
loopback the kernel moves data in steps of up to 64 KiB, so a reader slower
than about 2 KB/s can still go 30 s without a step, and is cut. Thirty
seconds is longer than a mobile handover or a congested Tor circuit stalls
an honest one.

Each listener has its own budget, so a flood on the onion listener leaves the
clearnet listener serving, and the other way round, and between them they
stay far below `LimitNOFILE=16384` in `runa.service` (a static download uses
two descriptors, the socket and the file). A client is its address on a
listener that sees clients directly, and its Tor circuit on the onion
listener. A connection counts from accept until it closes or becomes a
websocket, so a kept-alive connection waiting for its next request counts
too. Behind Caddy with `RUNA_TRUSTED_PROXY=1`, every connection comes from
Caddy, so there the client is the forwarded address and what counts is its
requests in flight: from the moment a request's headers are read until RÚNA
has handed over the last of its answer. A download holds its place for as
long as the visitor takes to read it, which is why the listener is sized for
about a hundred people fetching the bundle at once, and one address may
hold 64, enough for a school or an office opening a room together (though
on a full listener under attack it is the biggest holder that gives way
first, see below).
`RUNA_MAX_HTTP_CONNS_PER_IP` defaults to half of `RUNA_MAX_HTTP_CONNECTIONS`
when that is below 128.

A full listener is shared out fairly rather than first come, first served. A
newcomer whose client holds at least two fewer places than the client holding
the most takes that client's oldest place; a newcomer whose client would
become (or already is) the biggest holder is turned away. It does not matter
what the holders do with their places, whether they read slowly, send a byte
now and then or ask for `/version` every few seconds: what decides is how
many places each client holds. An IPv6 client is counted in its /64, its /56
and its /48 at once, and holds as many places as the largest of the three, so
the 65,536 /64s of one /48 hold as one client. IPv4 addresses are counted
one by one, and each Tor circuit is its own client.

Two consequences are worth knowing. First, the biggest holder is the one
that gives way, and under attack that can be an honest one: an office or a
school behind one address, or a Tor Browser loading the page over several
connections of one circuit, loses its oldest connections first, which are
often its downloads in progress (behind Caddy those visitors see a 502 and
reload). Second, once every holder has just one place, nobody new gets in,
since letting a newcomer in would only make it the biggest holder. So a
client with as many IPv4 addresses, separate IPv6 /48s or Tor circuits as the
listener has places, each holding one, can still fill it, and on the onion
listener that is 128 circuits, each paying Tor's proof of work while the
service is under load. Behind Caddy the clearnet listener only sees requests
in flight, so there an attacker needs that many forwarded addresses with an
answer stalled behind each.

A websocket leaves these limits once it is upgraded; the per-connection frame
and byte limits, the websocket caps and the websocket layer's own write limit
take over from there.

The stop limit comes after the restart countdown and the handover. The
handover gives every member still connected their room's ticket at once,
ahead of anything queued for them, waits up to 2 s in all for the tickets to
be written, then waits up to 3 s for the connections to close. After the drain,
the server waits up to 3 s more for clients that are still taking the last of
what they were sent, because once the process is gone, someone who is still
typing would lose their ticket to a reset. So the longest stop is
`RUNA_SHUTDOWN_GRACE_SECS`, plus 2 s, plus 3 s, plus the 10 s drain, plus 3 s,
however many members there are, and that has to stay below `TimeoutStopSec` in
`runa.service` (90 s as shipped). With the shipped 60 s grace that is 78 s. Through 0.5.6 the tickets went out one member at a time,
with up to 2 s for each member whose connection was backed up, behind
whatever was already queued for them.

Through 0.5.5 none of the first three existed: a connection that sent part of
its headers and stopped was held forever, with up to about 400 KB of buffer
behind it, and 1,000 of them held 425 MB in a local test. With the limits,
1,000 such connections held about 27 MB and were all closed 10 s later.
Through 0.5.5 the last three did not exist either: a client that sent a
request and never read the answer held the connection, and for a static file a second
descriptor, until the process exited, and enough of them used up the
descriptor table both listeners share, so nobody could connect. The memory a
partly sent body holds for its 10 s is now bounded by the connection caps.

On the clearnet side Caddy sits in front and meets every connection first,
so it has limits of its own. `deploy/Caddyfile.runa` carries two, and both
stay inside the RÚNA vhost:

- `request_body /api/* { max_size 96KB }`, a body cap a little above
  RÚNA's, so Caddy refuses a larger body without passing it on. Only `/api`
  takes a body, and the websocket path stays outside the cap whatever
  protocol carries the socket;
- `transport http { keepalive 5s }` on the `reverse_proxy`. RÚNA closes a
  kept-alive connection after 10 idle seconds, and Caddy keeps idle upstream
  connections for 2 minutes unless told otherwise. A POST that Caddy sends on
  a connection RÚNA is closing is not retried, and the visitor gets a 502, so
  Caddy has to let go first.

`deploy-oracle.sh` appends the vhost only on the first deploy. It never
edits a vhost that is already there. When the one on the box differs from
the shipped copy, it prints a notice and carries on. So on a box that already
runs RÚNA, or if you look after Caddy yourself, add these lines by hand
inside the RÚNA site block you already have, keeping its `log` and `tls`
lines as they are:

```caddy
	request_body /api/* {
		max_size 96KB
	}
	reverse_proxy 127.0.0.1:3000 {
		transport http {
			keepalive 5s
		}
	}
```

The `reverse_proxy` lines replace the plain `reverse_proxy 127.0.0.1:3000`
line. Then check the file with
`sudo caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile` and
load it with `sudo systemctl reload caddy`. A reload closes every open
websocket on the box, RÚNA's included, so do it while the rooms are quiet.

Caddy's read timeouts are global options (`servers { timeouts { ... } }`)
and apply to every site on the box, so the deploy does not set them. Caddy
documents defaults of 1 minute for `read_header` and 5 minutes for `idle`.
If every site on the box can live with it, something like this is a
reasonable backstop:

```caddy
{
	servers {
		timeouts {
			read_header 10s
			idle 2m
		}
	}
}
```

Check the option names against the documentation for the Caddy version on
the box (`caddy version`) before using them. The onion listener has no
proxy in front of it, which is why RÚNA's own limits are the ones that
count there.

## Onion service

```sh
RUNA_ONION=1 RUNA_HOST=runa.example.com RUNA_BOX_IP=203.0.113.10 ./scripts/deploy-oracle.sh
```

Someone who opens RÚNA through its onion address never gives it an IP
address: the server sees only the local Tor daemon, and their network sees
only that they use Tor. For anyone who could be harmed by being linked to a
room, that is the strongest protection RÚNA offers.

What the option does, and nothing else:

- Installs or upgrades `tor` from the Tor Project's own repository rather than
  Ubuntu's, whose copy sits in universe and gets no routine security updates.
  It fetches the repository's signing key, refuses it unless the fingerprint is
  `A3C4F0F979CAA22CDBA8F512EE8CBC9E886DDD89`, and writes three files:
  `/usr/share/keyrings/deb.torproject.org-keyring.gpg`,
  `/etc/apt/sources.list.d/tor.sources`, and
  `/etc/apt/apt.conf.d/52runa-torproject`, which lets unattended-upgrades
  apply Tor's releases the way it applies Ubuntu's.
- Adds one file to tor, `/etc/tor/torrc.d/runa.conf`, plus an `%include` line
  in `/etc/tor/torrc`, which upgrades keep. Caddy, its vhosts and every other
  service on the box are untouched.
- `HiddenServiceExportCircuitID haproxy` makes tor open each connection with
  a line naming its circuit. RÚNA's onion listener (`RUNA_ONION_BIND`,
  loopback only) treats each circuit as its own client, so one Tor visitor
  cannot spend everyone else's limits, and believes no `X-Forwarded-For`, so
  none can forge a fresh allowance.
- `HiddenServicePoWDefensesEnabled 1` makes opening circuits in bulk costly,
  since each circuit is a fresh allowance. If the box's tor build lacks it,
  the deploy says so and carries on without it.
- `HiddenServiceMaxStreams 64` with `HiddenServiceMaxStreamsCloseCircuit 1`
  makes tor tear down a circuit that opens more than 64 streams at once,
  which bounds one circuit's HTTP connections and websockets together. A Tor
  Browser opens at most six HTTP connections to one site and a websocket for
  each open room, so an honest visitor is far below it.
- tor keeps running through a deploy when its configuration has not changed, and
  is reloaded, which keeps open circuits, when it has. An upgrade of the tor
  package restarts it, whether the deploy or unattended-upgrades installs it,
  and that closes every onion visitor's connection. When it happens in a
  deploy, the script waits a few minutes at most for the onion service to answer
  again before it restarts RÚNA. A room with only onion visitors in it can still
  be lost on such a day, because a room nobody is in ends after a minute.
- `RUNA_ONION_URL` makes the clearnet pages send `Onion-Location`, so Tor
  Browser offers the onion address on its own.

The onion address lives in `/var/lib/tor/runa/`. **Back that directory up**
if the address is published anywhere: losing it means a new address. It is
tor's private key, so keep the backup as carefully as the box itself.

The onion service is for the systemd path; the Docker path does not set it up.

## After it is live

```sh
# Did a limit bind?
sudo journalctl -u runa | grep -E 'room budget exhausted|connection ceiling'

# Did the server ignore a setting, or is its ceiling over the unit's caps?
sudo journalctl -u runa | grep -E 'is set but|lower than worst_case_mib'

# Is the served bundle the one you built?
curl -s https://runa.example.com/version
```

- **A planned restart hands rooms over; a crash does not.** On `systemctl
  restart` (and every redeploy) the stopping process gives each connected
  member a ticket signed with `RUNA_RESTART_KEY`, and their pages rebuild the
  room on the new process. The key lives in `/etc/runa/restart.env` (root,
  0600), written once by the deploy script. Do not rotate it casually: tickets
  signed under the old key cannot be read under a new one, so the restart that
  changes it ends every open room. A crash skips the handover, so
  `Restart=on-failure` brings the service back without them. A non-zero
  restart count in `systemctl status runa` is worth investigating.
- **The handover needs up to eight seconds after the countdown.** Tickets go
  to every member at once, ahead of anything queued for them, with at most
  2 s spent waiting for them to be written, and the process then waits up to
  3 s for the connections to close and 3 s for the last bytes to be taken.
  `TimeoutStopSec` must cover `RUNA_SHUTDOWN_GRACE_SECS`
  plus that; the shipped 90 s against a 60 s countdown does.
- **Shared rooms cannot be created for a minute after each start** while a
  restart key is set: `POST /api/rooms/named` answers 503 `RESTARTING`, and
  the page says to try again in a minute. That minute is for members bringing
  their shared rooms back, so nobody watching for a name can take it first.
  Unlisted rooms and restores are not held.
- **The first deploy that brings the handover restarts the old binary**, which
  has never heard of tickets, so that one restart still ends open rooms. Every
  restart after it carries them over, except the one that installs 0.6.0
  over 0.5.x (see "Upgrading from 0.5.x to 0.6.0").
- **Check it is on** with `sudo journalctl -u runa | grep 'restart key'`: the
  process says at startup whether it will hand rooms over.
- **A reboot carries open rooms over too**, kernel updates included, as long as
  RÚNA stops before the proxy does. The unit's `After=` line sees to that for
  Caddy and tor; with another proxy, add its unit there. The machine has to be
  back within ten minutes, which is how long a ticket lasts. Losing power, or a
  killed process, still ends every room. This is for the systemd setup: nothing
  makes Docker's daemon stop the container before your proxy, so there run
  `docker stop -t 90 runa` before you reboot, and `docker start runa` after.
- **Rooms are not backed up, ever.** That is the product, not an omission.

## Backing out

```sh
./scripts/rollback-oracle.sh          # stop the service, leave Caddy alone
./scripts/rollback-oracle.sh --full   # also remove the Caddy vhost
```

This takes RÚNA off the box. To put the previous version back instead, see
[Going back a version](#going-back-a-version).

The `--full` form removes exactly the RÚNA vhost block, validates, and
restores its backup if validation fails. Other sites are untouched.
