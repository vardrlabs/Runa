# RÚNA Wire Protocol v1

Normative reference for the frame format, handshake, and relay semantics, for
implementers. The amendments at the bottom record additions the original design
required implicitly but did not enumerate in its frame-type table, and the
features added since.

## Transport rules

- The page connects over WSS only, except on loopback, where it accepts plain
  `ws://`. The server speaks plain HTTP and WebSocket and leaves TLS to the
  proxy in front of it, which the shipped configurations hold to TLS 1.3.
- Binary frames only for document traffic. Control-plane bodies (JOIN,
  JOIN_ACK, PEER_JOIN/LEAVE, PURGE_ACK, ERROR) are UTF-8 JSON. Document
  payloads are ciphertext blobs; shred payloads are canonical CBOR *inside*
  AES-256-GCM.
- Limits, by default: frame ≤ 1 MiB · room log ≤ 32 MiB · peers per room ≤ 32.
  All three can be set (`RUNA_MAX_FRAME`, from 1 KiB to 8 MiB; `RUNA_MAX_LOG`;
  `RUNA_MAX_PEERS`, which the server lowers if a frame could then wait too long
  for its turn). Sending limits are below, under "Flow limits".
- The JSON body of a DOC_SYNC_REQ, a TTL_EXTEND or a PURGE_ACK may be at most 4
  KiB. A larger one, or one that does not parse, is ignored.

## Frame layout

```
 offset size  field           notes
 ------ ----  --------------  --------------------------------------------
 0      2     magic           0x52 0x55 ("RU")
 2      1     version         0x01
 3      1     frame_type      see table
 4      16    room_id         128-bit internal id
 20     4     epoch           u32 BE, rekey generation (amendment J)
 24     4     nonce_sess      first 4 bytes of this connection's nonce session id
 28     4     flags           bit0 padded, bit1 compressed, rest reserved 0
 --- body: see per-type table
```

The 32-byte header is authenticated as AAD for every encrypted frame, together
with `"runa/v1" || room_id || frame_type || sender_peer_id || counter`.

Encrypted body = `counter` (8 B BE) `||` AES-256-GCM output `||` tag (16 B).

## Frame types

| Value | Name | Dir | Body |
|---|---|---|---|
| 0x01 | JOIN | C→S | JSON `{auth_key_b64? (32 B), session_pubkey_b64 (32 B), client_version, acks?, indexed?, heartbeat?, kx_pubkey?, kx_sig?, reload_notice?}`; amendments E, G, H, J; `reload_notice` (from 0.5.6) says the page understands 4016 |
| 0x02 | JOIN_ACK | S→C | JSON `{peer_id, epoch, log_len, base_index, has_snapshot, older_root, ttl, elapsed_secs, removal_wait_secs?, ceiling_optout, kdf:{alg,m,t,p,salt_b64}, config_blob?, roster:[{peer_id,pubkey_b64,joined_at_seq,kx_pubkey?,kx_sig?}], acks?, limits?:{max_frame_bytes,frames_per_sec,bytes_per_sec}, indexed?, heartbeat?, log_id, root_epoch}`; amendments E, G, H, I, J; `older_root`, amendment K |
| 0x03 | DOC_UPDATE | both | encrypted Yjs update, or one part of a split one; amendment E |
| 0x04 | DOC_SYNC_REQ | C→S | JSON `{from_index}` (index form; state vectors leak clocks and are not used) |
| 0x05 | DOC_SYNC_RESP | S→C | one or more encrypted entries: snapshot blob then tail |
| 0x06 | AWARENESS | both | encrypted JSON presence `{h, k, l, c, d?}`: handle, colour index 0–5, cursor line and column, and an optional 16-hex document hash. Receivers ignore `h` and derive the handle from the sender's roster public key, clamp `k`, `l` and `c`, and discard any `d` that is not 16 hex characters. Not the y-protocols awareness format. |
| 0x07 | PEER_JOIN | S→C | JSON `{peer_id, pubkey_b64, joined_at_seq, kx_pubkey?, kx_sig?}`; amendment J |
| 0x08 | PEER_LEAVE | S→C | JSON `{peer_id, reason}` |
| 0x09 | **DOC_ACK** | S→C | JSON `{ok, index?, epoch?}`, to the sender of each DOC_UPDATE, only if its JOIN asked; `epoch` only on a refusal for a stale epoch. Amendments E, J |
| 0x10 | SHRED_REQUEST / SHRED_VOTE / SHRED_CANCEL (0x11, 0x12) | both | encrypted canonical-CBOR payload + Ed25519 signature over CBOR. No count fields exist anywhere. UNANIMOUS only, deadline at most 120 000 ms (amendment A). |
| 0x13 | PURGE | S→C | JSON `{reason}` tombstone signal |
| 0x14 | **PURGE_ACK** | C→S | JSON `{request_id}`; amendment A, below |
| 0x15 | **RESTART_NOTICE** | S→C | JSON `{in_secs, handover}`: the process stops in this many seconds; `handover` says whether rooms will carry over; amendments F, I |
| 0x16 | **RESTART_TICKET** | S→C | JSON `{ticket}`, sent as the process stops; the connection is then closed with 1012; amendment I |
| 0x17 | **PING** | C→S | JSON `{}`, only on a connection whose JOIN asked for `heartbeat`; amendment G |
| 0x18 | **PONG** | S→C | JSON `{roster:[{peer_id,pubkey_b64,joined_at_seq,kx_pubkey?,kx_sig?}], older_root}`; amendments G, J, K |
| 0x19 | **HELD** | S→C | JSON `{held_ms}`, only on a connection whose JOIN asked for `heartbeat`: a frame it sent is waiting for the room's budget, or a commit for its signature checks; amendment G |
| 0x20 | **EPOCH_KEY** | both | signed canonical-CBOR body holding one wrapped secret per recipient. The server reads only the header epoch; amendment J |
| 0x23 | **EVICT_COMMIT** | both | a fixed binary clear part the server reads, then a signed CBOR tail it does not; amendment K |
| 0x24 | **EVICT_REQUEST** / **EVICT_VOTE** / **EVICT_CANCEL** (0x25, 0x26) | both | encrypted canonical-CBOR payload, relayed like the SHRED frames; amendment K |
| 0x22 | **TTL_EXTEND** | both | JSON `{add_secs}` C→S; server broadcasts `{added_by, add_secs, effective_secs, kind}`; amendment D |
| 0x21 | **SNAPSHOT** | C→S | header ‖ `covers_up_to_index` u64 BE (8 B plaintext) ‖ encrypted blob; amendment B, below |
| 0x30 | ERROR | S→C | JSON `{code}` |

Error codes: 4001 AUTH_FAILED · 4002 RATE_LIMITED · 4003 ROOM_FULL ·
4004 FRAME_TOO_LARGE · 4005 PROTOCOL_ERROR · 4006 EPOCH_STALE ·
4007 TOO_MANY_CONNECTIONS · 4008 SERVER_FULL ·
4010 PURGED · 4011 EXPIRED · 4012 NAME_TAKEN · 4013 NAME_INVALID ·
4014 EVICTED · 4015 IDLE · 4016 RELOAD_REQUIRED · 4017 LEFT_OUT.

A JOIN that asks for `heartbeat` but carries no key-agreement key (amendment
J) comes from a page of 0.5.0 to 0.5.6, still open across the upgrade. Such a
page does not understand HELD (amendment G), so it would give up a connection
that is only waiting its turn and come back as a newcomer to any running
vote, and it cannot be handed a rotated key or vote on a removal. After its
key has been checked, the server turns it away, with one of two codes:

- 4016 RELOAD_REQUIRED, as an ERROR and then as the close code, when the JOIN
  says `reload_notice: true` (0.5.6, and every page from 0.6.0 on). The page stops
  reconnecting, keeps the editor and its text on screen (read-only), keeps
  the room's key, and asks the person to copy what they need and the room's
  link, then reload the tab; a Highest-security room adds that the tab alone
  holds the room's key. It does not navigate away and does not wipe on the
  notice. An idle room's expiry clock stops, since the tab can no longer see
  the room's activity; an absolute deadline still runs. (The same holds for a
  tab that was removed or left out, 4014 and 4017.) A 4016 that answers
  the first JOIN shows the same notice in place of "connecting"; before the
  room has said its level, a 0.6.0 page uses the Highest wording for an
  unlisted room, since its key is then in the tab's memory only. 0.6.0 pages
  send `reload_notice` too and handle 4016 as 0.5.6 pages do, with the same
  words, for later upgrades. They also take down the restart's "keep this tab
  open" notice, which a 0.5.6 page leaves standing above this one, and put
  away everything that would ask the server for something (Steady, Remove
  someone, Change link, Shred, Extend), keeping Copy link and Export.
- 4004, as an ERROR and then as the close code, when it does not (0.5.0 to
  0.5.5). Those pages know no answer that asks for a reload, and an unknown
  code makes them retry in silence. With 4004 they say "This room is full and
  your latest edits did not reach anyone. Copy your work out and start a new
  room.", keep their text on screen and keep trying, which is the safest answer
  for their text. The reason it shows is wrong: the room is not full. Their
  idle expiry clock keeps running while they are turned away, so an idle
  room's tab clears itself when the room's idle time is up.

Every page from 0.6.0 sends a key-agreement key, so neither reaches it.

A page of 0.2.0 to 0.4.0 asks for no heartbeat, so the server cannot tell it
by this rule and lets it in. It has no deadline on what it sends, so a held
frame does not make it give up its connection. It cannot vote on a removal,
so none can pass while it is open (amendment K), and it cannot be handed a
rotated key, so after a rotation it has to be reloaded.

At the upgrade to 0.6.0 itself this costs open rooms their contents. A room
brought back by a restart ticket starts empty and is filled from its members'
pages (amendment I), and here those pages are the ones turned away, so the
room comes back empty and the only copy of the document is on the refused
tabs' screens. The restart that installs 0.6.0 also runs under 0.5.6's
handover, without the fixes in amendment I below, so a room may not come
back at all. The upgrade note in the changelog and DEPLOY.md ("Upgrading from
0.5.x to 0.6.0") say to copy each document out before the upgrade or from
the refused tab, reload, and have one person paste it back.

4015 is a close code: the server closes a joined connection that has completed
no message for three minutes (`socket_idle_limit`). Every limit on a
connection counts whole messages, so without it a connection could hold an
unfinished one in the websocket layer for good. Only a complete binary message
counts; WebSocket ping and pong frames do not, since they may arrive between
the fragments of an unfinished message. A message the room's budget holds
back (see "Flow limits") has been completed, and while it waits the server
reads nothing more from that connection, so the wait does not count: the three
minutes start again when the room takes it. A client that pings (amendment G)
never sees it. A client that sees it reconnects as after any other drop.

4014 arrives as an ERROR and then as the close code of the connection of a
peer the room has removed (amendment K). A client stops reconnecting when it
sees either.

4017 LEFT_OUT arrives the same way, at a connection that joined after a
removal or link change was asked for and so was not given the room's new link
or passphrase (amendment K). A client that sees either stops reconnecting,
keeps its document on screen and says it was left out. A client that does not
know the code would reconnect with the old key and be refused with 4001, but
no release that can meet one predates the code.

1012 (the standard *Service Restart* close code) ends every connection that
was handed a restart ticket (amendment I).

4007 and 4008 arrive as WebSocket close codes, not ERROR frames: the server
refuses these connections before any frame is read. 4007 means this address
already holds `RUNA_MAX_CONNS_PER_IP` connections; 4008 means the process holds
`RUNA_MAX_CONNECTIONS`, or the network this client is part of holds its half of
them: the clients of one IPv6 /48 (or /56) between them, and all Tor circuits
between them, may take at most half (or `RUNA_MAX_CONNS_PER_IP`, if that is
more). Both are temporary, so clients say so and keep retrying on their backoff.

**Join failures are deliberately indistinguishable.** A bad key, an unknown
room id, a room mid-purge, and a room that has exhausted its auth attempts all
answer 4001 after the same floor delay. Returning 4002 for the throttled case
made "does this room exist" a five-guess question. Unlisted room ids are
assigned by the server for the same reason: a creation endpoint that answered
409 for a live id and 201 for an unused one is the same oracle by another
route.

Someone turned away with the right key before the room's budget has been
charged for them (4003 from a full room, and the 4016 or 4004 an old page gets,
above) waits out the same floor. They learn nothing from it that the code does
not say. It is there because an answer at once let a hundred sockets ask 20,000
times a second.

Wrong passphrase and missing room are deliberately the same code (4001) with
identical timing (250 ms floor on the auth path).

The same holds for everything a socket can send before its key is checked. A
first message that is not a binary JOIN for the room in the path (a Ping, a
Text frame, a Close, a malformed header, or nothing within 10 s) gets the floor
delay and then 4001, whether or not the room exists. The floor is counted
from the moment the first message arrives, and every refusal answers when it
ends, so work done before the answer (a live room parses the JOIN and checks
its key, a missing room does neither) does not show in its timing. A JOIN over
`RUNA_MAX_FRAME` is answered with 4004 at once, before the room is looked up,
so it says nothing about the room either. Every well-formed JOIN is charged one
attempt against the per-address limit (30 a minute) before the room is
looked up, and the attempt is refunded only when the key is accepted, so a
guess at a missing id costs the same as a guess at a live one. Before the fix
for audit S1 (December 2026) a live room dropped those first messages at once,
answered an oversized JOIN with 4004 where a missing room answered 4001, and
charged the limit only for live rooms, and each of those told the two apart.

**Looking up a shared name** (`POST /api/names/resolve`) is held to three limits
at once, and a lookup over any of them gets 429: 20 a minute for one client (an
IPv6 client counts by its /64), 100 a minute for each larger network it is part
of (its IPv6 /56, its /48, and all Tor circuits together), and 200 a minute for
the whole server. The middle one is half the last, so that one host with a
routed /48, or one Tor client opening circuits, cannot use up every lookup
there is. Two such networks together still can, or ten clients with nothing in
common, and while they do nobody new finds a shared name.
`RUNA_NAME_LOOKUP_IP_MIN` and `RUNA_NAME_LOOKUP_GLOBAL_MIN` set the first and
the last, and the middle one is half the last, or the first if that is more.

**JOIN_ACK's expiry fields.** For an absolute expiry, `ttl.secs` is the time
*remaining*, and `elapsed_secs` is the room's age by the server's clock. It is
sent rather than computed by the client, so a difference between the two clocks
cannot look like tampering. `config_blob` is the room's AEAD-protected config,
holding the expiry the creator chose. The client compares `ttl.secs +
elapsed_secs` with that duration and, if the server claims less, shows a
mismatch warning and uses the sealed value. This catches a server that
contradicts itself, not one that lies about both fields; see the threat model's
known limits.

## Server semantics per frame

- Of a frame that carries ciphertext the server parses **only** the 32-byte
  header (plus SNAPSHOT's 8-byte index, and the clear part of an EVICT_COMMIT,
  amendment K). It never reads past that boundary. Any function that inspects
  payload bytes is a design violation.
- DOC_UPDATE: append to room log (cap enforced), fan out to other peers, and
  acknowledge to the sender if it asked (amendment E).
- AWARENESS: relay to other peers (sender excluded). Lossy: a peer whose
  outbound queue is busy misses the frame and is not dropped for it (see
  "Flow limits"). The client sends its presence again every ten seconds, and
  Steady mode's cover is AWARENESS that receivers discard.
- DOC_SYNC_REQ `{from_index}`: if `from_index <= base_index` send latest
  snapshot (if any) followed by the full tail; else send tail from
  `from_index`. Responses are re-framed as encrypted blobs relayed verbatim
  from stored log bytes: the server cannot decrypt or merge them. The answer
  stops at the log's length when the request arrived; later entries reach the
  connection live. The server reads the log as the connection's queue drains
  rather than copying the tail up front, so if a snapshot compacts the log
  past the entries a replay has not sent yet, it sends that snapshot (which
  holds them) and goes on from the index it covers. A client applies a
  snapshot whenever it arrives, so this costs nothing to one that already
  had it from the live relay.
- SNAPSHOT: record `covers_up_to_index`, drop log entries it supersedes,
  store the opaque snapshot bytes as the room's current snapshot. It verifies
  nothing and understands nothing. It takes one only from the connected peer
  with the lowest `joined_at_seq`, and answers any other with ERROR 4005, but
  for the one snapshot a room needs after a re-root, which it takes from any
  member (amendment K).
- SHRED_*: relay verbatim to other peers (sender excluded). Count nothing,
  decide nothing.
- EVICT_REQUEST, EVICT_VOTE, EVICT_CANCEL: relay verbatim to other peers
  (sender excluded), like SHRED_*, held to the room's epoch. For an
  EVICT_REQUEST the server first notes who was connected, as it does for a
  SHRED_REQUEST, and holds key changes in the room; for an EVICT_VOTE it notes
  that its sender has answered; an EVICT_CANCEL ends its sender's hold
  (amendment K). An EVICT_REQUEST is dropped in the first 60 seconds after a
  restart ticket brought the room back (amendment I).
- EVICT_COMMIT: check the votes and, if they pass, replace the room's verifier,
  salt and config, move it to a new root and close every connection still open
  that holds the target's signing key or did not vote, all at once. See
  amendment K.
- EPOCH_KEY: a header epoch one above the room's advances the room to it, and
  only the first such frame for that epoch does; a header epoch equal to the
  room's is a handover and is relayed as it is; anything else is dropped. See
  amendment J for the limits and the overlap window.
- Any encrypted frame whose header epoch is below the room's is refused once
  the overlap window has passed (amendment J).
- PURGE_ACK: count the sender's ack for `{request_id}`, and purge the room
  once everyone who has to agree has acked the same id. Amendment A says who
  that is. The server fixes it when the first ack for the id arrives, so a peer
  cannot bank approvals from throwaway sockets and drop them to shrink the
  count. An ack is taken only from a connected peer and still counts after that
  peer has left, because every member acks, wipes and leaves. The ledger holds
  at most 16 request ids of at most 128 bytes, and drops a set that has not
  completed after 30 seconds. An unacknowledged request leaves the room intact.

## Flow limits

Each connection may send `RUNA_FRAME_RATE` frames (default 100) and
`RUNA_BYTE_RATE` bytes (default 1 MiB) a second, each with a burst of twice
that. WebSocket pings and pongs count like any message. A connection that goes
past either is closed with 4002, and a client
that asked for acks is told both in `limits` so it can pace itself under half.

On top of that, everything that reaches anyone but its sender counts against
one budget for the whole room, shared by all of its connections:
`RUNA_ROOM_BYTE_RATE` bytes a second (default 1 MiB, never below
`RUNA_BYTE_RATE`), with a burst of twice that but no more than half of one
peer's outbound queue, and never less than one whole frame. Each frame costs
what it puts in each peer's queue: its length plus 88 bytes. A TTL_EXTEND is
answered with a larger event to every member, so it costs that event (256
bytes plus 88). A join costs its PEER_JOIN and the PEER_LEAVE that will
follow it (768 bytes), paid before the connection is let in, so connections
joining and leaving over and over reach nobody's queue faster than the room
may send. PING, DOC_SYNC_REQ and PURGE_ACK are answered to the sender alone
and are not counted.

The room's budget is not a reason to close anyone: a frame it cannot take yet
waits, the server stops reading that connection until the room can take it,
and the sender's own TCP window pushes back. A join it cannot pay for yet waits
the same way. Frames from one connection keep their order. Waiting frames are
served in turn by weighted fair queueing on two levels: client addresses take
turns, and within an address its connections take turns. Each frame gets a
finishing tag, where its address's (or connection's) previous frame finished
or the room's virtual time when it started waiting if that is later, plus its
cost; the virtual time moves on by each frame's cost over the addresses (or
connections) that have something waiting, as a perfectly fair server's would.
A frame's start is fixed when it starts
waiting, and an address is remembered after its last connection leaves for as
long as it still owes the room a turn. Frames go in
order of their tags, smaller frame first on a tie, and a frame passes once the
budget holds enough for it and for every frame ahead of it, so nobody spends
what a frame ahead of them is waiting for. Bytes are therefore shared evenly
between the client addresses that keep something waiting, and evenly between
one address's connections: a member with 31 connections from one address gets
one address's share, not 31. A small frame from someone who has sent little
lately finishes early and goes next, whatever size the flood's frames are:
measured on the shipped settings, a typed edit or a join under a flood of
whole 1 MiB frames from 31 connections waits 0 to 4 ms, whether they come
from one address or 31.

A frame that has waited ten seconds can also go by age: it then waits only for
frames that are older and have waited as long, and the others may send one
byte for every three those aged frames do. A connection has one frame waiting
at a time, so at most one from each other connection can be older. An aged
frame whose turn has come but whose connection does not take it, because it is
busy writing to a client that is not reading, may hold the others up for half a
second in all, and after that nobody waits for it. Each connection also has a
small allowance of its own, 1/256 of the room's rate (4 KiB a second by
default, up to four seconds of it saved, none on connecting), and a frame that
fits it goes at once. It keeps typing and votes moving for someone who shares
an address with a flooder. Together these give every frame a bound that does
not depend on what the others do: with the shipped 1 MiB frames, 1 MiB a second
and 32 people it is 77 seconds. In a simulation a whole 1 MiB frame waited 2 to
34 seconds under floods from 31 connections: from one address, from 31, coming
back under the same address after every frame, sharing the member's own
address, or letting their turns lapse one after another. The server keeps the
bound under 100 seconds by capping the room's size if it has to (see
`RUNA_MAX_PEERS`), so it stays within the two minutes a client allows each held
frame. It is per frame: a long run of large frames
from one member, a big paste in parts, waits for each part in turn, and a
client counts each part's two minutes from when it becomes the oldest waiting
(amendment G). An IPv6 client counts by its /64, as for every per-address limit. A client
over Tor arrives with an address per circuit, so an onion flooder gets a
share per circuit, as every connection did before; nobody gets less than one
connection's share. Among
frames that are not aged, one whose connection has not asked for 500 ms (busy
writing to a slow link, say) is passed over until it asks again. The bound
above is for a connection that keeps asking, which a member whose own link
needs more than half a second for each frame it is sent does not always do. Once the budget takes a frame that
waited, or once a write to a member whose link had stalled finally goes
out (the server reads nothing from that member meanwhile either), the
connection's own frame and byte limits are credited with what they refilled
while it waited (up to 10 seconds of it, spent first and only for as long as
the wait lasted), so frames the client went on sending at its
usual pace, which reach the server together when the wait ends, are not taken
for a burst and closed with 4002. A connection whose frame has waited for a
second is told so (HELD, amendment G). Without the room budget, a member with
31 extra connections could send 31 bursts at once and fill a slower member's
queue.

Each peer's outbound queue holds `RUNA_MAX_QUEUE_KB` (default 4 MiB, never
below two frames), counting every frame's length plus 64 bytes. A peer whose
queue cannot take a DOC_UPDATE, SNAPSHOT, SHRED, EVICT, EPOCH_KEY, TTL or
roster frame is dropped from the room: losing one silently would leave it out
of step. Its connection is then closed at once, with no close code and without
sending what was still queued (a removal's final ERROR excepted),
and its PINGs are no longer answered, so the client sees the drop now rather
than once a slow link has carried everything that was queued, and resyncs when
it joins again. AWARENESS and log replay (DOC_SYNC_REQ's answer) may only use half
of the queue. AWARENESS that does not fit is skipped for that peer; replay
waits for room. The other half is kept for the frames a peer must have, and
the room's burst is no larger than that half (give or take one frame's 88
bytes), so a peer is dropped only when it cannot keep up with what the room
as a whole may send, however many connections one member opens. A peer whose
link is slower than the room's budget can still be dropped by a member who
sends frames it must have (DOC_UPDATE) at the budget: the server drops a
reader that cannot keep up rather than slow the whole room down to it.

What the server had already written when it closed a connection, the close code
included, is still delivered to a client that goes on taking it. One that takes
nothing for 30 seconds, or has not finished after two minutes, is reset. The
number of closed connections waiting this way is bounded, and past the bound
the client holding the most of them loses one of its own.

## Amendments to the master spec's table (documented honestly)

**A · PURGE_ACK (0x14).** Spec §5.6 step 9 has clients acknowledge a shred so
the server can destroy its own copy, but no such frame type exists in §5.2,
and an encrypted ack could not be counted by a blind relay. Added 0x14 as an
unencrypted one-field frame. The server purges only when every peer in the
cohort has acked the same `request_id`, and nothing else can end a room early:
an unacknowledged request leaves it intact. Acks are unauthenticated, which is
acceptable because the quorum, not the individual ack, is the control, and
the server holds no keys either way.

When a SHRED_REQUEST passes through, the server records the time and the
connections it reached: every connection still in the room once the request
has been queued to it. Only the most recent request is kept, and it counts for
180 seconds: the longest vote a client accepts is two minutes, and a vote that
runs longer finds no record, so everyone connected has to ack it. The cohort
is fixed when the first ack arrives. If every connection the request reached
is still connected, the cohort is those connections, and anyone who connected
after the request is left out, whatever signing key they give. The request is
never replayed, so a peer who arrives mid-vote can neither see it nor vote in
it, and the voters' clients count them out too, since the roster is frozen
into the request. Counting them here meant one arrival mid-vote kept a room
alive that every voter had shredded. Each client acks before its wipe closes
its socket, so every voter is still connected at the first ack. It wipes only
once the server has read that ack: it sends a PING right behind it, and since
the server reads a connection's frames in order, the PONG proves it (the
room's PURGE does as well). With no answer within the time an ack is given, or
once the connection drops, the client wipes nothing and says that the room may
still be there. A client that is not connected sends no request, counts no
approval of its own, and says so. Through 0.5.6 it wiped either way, so
someone alone who shredded while their connection was down was shown the
tombstone for a room that was still open. If any
connection the request reached has gone (left, reloaded, reconnected after a
network blip, or been dropped by the server), the record is void and every
connected peer is in the cohort, as with no request in the last 180 seconds:
the server cannot tell a departure from a reload, and a reload makes a new
connection and a new signing key. A cohort taken that way is only whoever was
connected at the first ack, so when such a set completes, everyone connected
at that moment has to have acked as well. Before the audit of December 2026
(MP-1) only the first ack's cohort counted, and one member could ack from one
tab while the others were out for a moment and from a second tab 30 seconds
later, and purge the room with the others back in it and never asked. The cost
is that when no record counts, someone who arrives between the first ack and
the last keeps the room open. A request that passes within 30 seconds
after any connection left the room, a wait that a JOIN refused because the
room is full can keep open (below), is recorded as reaching nobody, which
voids it in the same way: the member who left was not reached, and would come back
after the request as a newcomer. 30 seconds covers the client's longest
reconnect delay (15 seconds plus jitter, under 20 seconds), counted from when
the client can see its connection end: a connection the room dropped while its
socket was still open counts as leaving now for as long as that socket lasts,
and its 30 seconds start when the socket has ended. Only a connection
that had not acked counts as leaving here: one that has acked is leaving to
wipe. A connection removed by an EVICT_COMMIT
(amendment K), the target or a peer closed with 4005, is taken out of the
record instead and does not count as leaving, so the rest of the cohort can
still finish the vote. The record is the server's own, so no peer can shrink
it. Two limits follow. A member who is alone in the room when its own request
passes, with no such wait open, can purge the room
alone for the next 180 seconds, even if others join meanwhile. And anyone in
the room can keep it open on purpose: a member present at the request can
approve and never ack, and anyone with the link can send a request of their
own mid-vote, which the server cannot tell from a voter's, so that the record
then includes them. Both have been true since the cohort was introduced.

The same 30 seconds hold a purge back. If a connection that had not acked left
the room less than 30 seconds before the ack that would complete a set, or
the room dropped one whose socket has not closed yet, the purge waits until
that departure is 30 seconds old, and from then on it also
needs an ack from every connection connected at that point. With no request
recorded, the cohort is everyone connected, so a member who made the server
drop the others (a full queue is dropped from the room) could otherwise ack in
the moment before they reconnected and purge alone. The members have acked
and gone to wipe by then and send nothing more, so the server settles the set
itself when the wait is over. A member who left and does not come back delays
an honest purge by up to 30 seconds; one who comes back has to ack, which an
honest client that never saw the vote does not, so the purge then does not
happen. The same goes for someone who voted, wiped, and opens the link again
during the wait to see whether the room is gone: their new tab never saw the
vote, and the room stays. The shred dialog and the tombstone page say so. A JOIN that presented the room's key and was refused because the room
is full (4003) while such a departure's 30 seconds are running starts them
again, so filling the room's own slots does not keep a member out past the
wait: pushing a member out is itself a departure, the server closes the
pushed-out connection at once and holds the wait open until it has closed, the
client tries again within 20 seconds of seeing it close, and so while the
person who left keeps being refused, the purge keeps waiting. A refusal never opens a wait: someone knocking at a full
room when nobody has left in the 30 seconds before does not hold back an
honest purge, which would
otherwise end with the members wiped and gone and the knocker let in, holding
the room open. A member away for longer than 30 seconds who then finds the
room full is not waited for, as one still away would not be. Someone able to
keep a member out for longer than 30 seconds in another way, by using up the
connections one address or the whole server may hold, can still purge without
them. When the wait is over the server purges that room only if it still holds
it under its id.

A room brought back by a restart ticket (amendment I) treats its first 60
seconds the same way, since the handover put every member out at once: a
departure counts as still going on until 30 seconds after the restore. A
SHRED_REQUEST in that minute is recorded as reaching nobody, and a purge that
would complete in it waits until it is over and then needs an ack from
everyone connected. Before the audit of December 2026 (MP-2) nobody had "left"
the new room, so the first member back could ack alone and end it for the
others before their pages had reconnected. A shred that everyone agrees in
that minute therefore ends the server's copy when the minute is over. A member
who takes longer than the minute to come back is not waited for, as with any
departure.

A partial set of acks is dropped after 30 seconds, counted again
from when such a wait ends: a real decision's acks all arrive within a round
trip, and a stale set would otherwise hold its cohort over the next one.

A shred is decided by UNANIMOUS only: every entry in the roster the request
froze has to approve, and a single REJECT ends it. A client refuses a request
naming any other policy (INITIATOR, MAJORITY and THRESHOLD, which older builds
could send) and one whose `deadlineMs` is negative or above 120 000, and it never
asks for more than that itself. Someone who joins under several identities, or
opens several tabs, is several entries in that roster: each of them has to
agree and each can refuse, but none of them can outvote anyone.

A shred vote signs only the request id, the room, the epoch and the roster, so
each client also binds requests and votes to where they came from. It takes a
SHRED_REQUEST only from the connection of the peer it names as initiator, and a
SHRED_VOTE only from the connection of the peer it names as voter (the sender
the relay attached, which the frame's AEAD binds), and either only for its own
room; a vote must carry the epoch of the request it answers. The sender binding
is what stops a member from passing off another member's vote as their own. On
top of it, a client refuses a request whose id is among the last 256 it has
made or taken, which only stops it taking the same request twice within those
256; the record starts empty when the page loads. A vote that has expired, been
rejected or been approved stays that way: presence changes and late ballots do
not reopen it.

**B · SNAPSHOT (0x21) with plaintext index extension.** Late joiners need a
compacted history, which requires the server to truncate at an index it
cannot read from ciphertext, so the index must travel outside it. Added 0x21 whose body begins
with an 8-byte big-endian `covers_up_to_index` before the ciphertext; these 8
bytes are included in the AAD, so tampering breaks authentication and clients
reject the frame. The server learns one integer it already needed; nothing else.

**C · Sender envelope on relayed frames (S→C).** The AAD construction binds
`senderPeerId`, but the 32-byte header has no sender field, and the
receiver needs it to rebuild the AEAD. When the server fans out a C-originated
encrypted frame it emits `original_header(32 B) || sender_peer_id(16 B) ||
original_body`. These 16 bytes are written by the server, never inspected by
it, and are consumed by receivers as an AAD input. Sync responses reuse the
stored entry's original frame type; frame type 0x05 therefore stays reserved.
Server-authored event frames (JOIN_ACK, PEER_JOIN, PEER_LEAVE, PURGE, ERROR,
TTL_EXTEND, DOC_ACK, RESTART_NOTICE, RESTART_TICKET, PONG, HELD) are **never enveloped**: receivers read their JSON directly from
the body; only relayed peer ciphertext carries the sender envelope. These
frames also carry epoch 0 by construction, so receivers must exempt them from
the epoch-staleness check. Both invariants are pinned by tests in
`server/tests/hardening.rs`.

**D · TTL_EXTEND (0x22).** Any single peer may extend the room's timer
(shortening still requires shred quorum), but no frame existed for it. Extension pushes the room's effective deadline
out monotonically (never shortens); the server clamps each addition to ≤720 h
**and the accumulated extension to ≤720 h in total**, so replaying the frame
cannot pin a room in memory indefinitely. The broadcast carries both
`effective_secs` (the room's total configured lifetime) and `remaining_secs`
(what is actually left, measured by the server). Clients re-anchor on
`remaining_secs`: `add_secs` is a request, not a result, and a client that
added its own request locally would drift past the real deadline once the
clamp engaged. The broadcast is the server's word, so a client takes it only
when it moves the expiry later: one that would end the room sooner than the
client already knows it ends (counting the time since by whichever of its
clocks moved further, with 30 seconds' allowance that never shortens
anything), shrink an idle window, or name another kind of expiry is ignored
and raises the TTL-mismatch warning. Through 0.5.6 it was taken as sent, so one
frame with `remaining_secs: 1` ended a room a second later. A reconnect's
JOIN_ACK is held to the same rule, and one that leaves out the config blob or
sends one that will not open is checked against the sealed config the client
already holds, which it keeps, and cannot change the kind of expiry. The
clear-text form is acceptable because TTL is public scheduling information by
design: the server must know it to enforce it.

**E · DOC_ACK (0x09), resending, and split updates.** DOC_UPDATE was
fire-and-forget, so a client could not tell an update the server stored from
one written into a connection that had already died, which a browser goes on
reporting as open until TCP gives up, often for minutes. Edits typed in that
window were lost, and nothing noticed.

- A client that sends `acks: true` in JOIN receives one DOC_ACK per DOC_UPDATE
  it sends, in the order sent: `{ok: true, index}` once the frame is in the
  log, `{ok: false}` when the log refused it. Its JOIN_ACK carries `acks: true`
  and `limits: {max_frame_bytes, frames_per_sec, bytes_per_sec}`. A client that
  does not ask sees neither field and never receives 0x09.
- The client keeps each update until it is acknowledged and resends whatever
  is outstanding on its next connection, paced under half of `limits`. An
  update unacknowledged for ten seconds means the connection is dead, and the
  client abandons it without waiting for the browser to agree. Yjs discards
  what it already holds, so resending something that did arrive costs log
  space and nothing else.
- An update the log refused is not sent again as it was, and nothing written
  after it is sent on its own: it builds on the refused one, so the log would
  store it and nobody could apply it. (Through 0.5.6 it was sent, and nothing
  that tab wrote reached anyone again.) Ten seconds later, with up to a fifth
  more so that the tabs of a full room do not all try at once, the client sends
  one update with everything the log is missing from its copy as it is then,
  without the rest of the document. Each refusal doubles the wait, up to two
  minutes. A reconnect does not cut it short, but if the join finds a new log
  (amendment I) the whole document goes out at once. One that takes several
  frames leaves parts in the log when it is refused, so it is tried again only
  after five minutes, then ten, twenty and so on up to an hour, for as long as
  the tab is open, or within seconds once it is at most half the size of the
  smallest one refused. In Steady mode it leaves on a tick like any edit.
  Nothing counts as made good until an update with everything refused so far is
  stored: one refused while that update waited goes into the next. The page
  says that the room lacks something from the first `{ok: false}` until then,
  and goes by that answer, not by ERROR 4004, which the server may drop when
  the connection's queue is full.
- No encrypted frame is sent before JOIN_ACK. Until then the client does not
  know the peer id that receivers bind into the AAD, so anything it sent would
  be rejected by every peer while the server stored it regardless.
- An update that does not fit in `max_frame_bytes` is sent as parts, each its
  own DOC_UPDATE. A part's plaintext is `u32 0xFFFFFFFF` ‖ 8-byte random
  message id ‖ `index` u16 ‖ `total` u16 ‖ data length u32 ‖ data ‖ zero
  padding to a 256-byte bucket. The marker is larger than any real length
  prefix, so a client that predates parts drops one as corrupt rather than
  applying half an update. Receivers apply the update once every part has
  arrived. A message lapses when no part of it has arrived for two minutes
  of the receiver being joined and awake (gaps of more than 75 s between the
  receiver's looks, on whichever of its clocks moved further, do not count,
  so time offline, frozen or asleep does not). The first lapse counts
  nothing and asks for the log again from the message's first index; only a
  message that lapses again after the server answered, or whose answered
  ask brought none of it back, has its entries counted (amendment H), and
  not while the receiver waits for a key. An ask is answered for a message
  once a DOC_UPDATE in [from, highest index relayed when it was asked]
  arrives at or past the message's last index, after one at or below its
  first index: the log held them, so they are a replay that began at or
  below the message (not one already running from higher up, kept while
  this request was dropped), and it has passed the message. The server drops a
  sync request while a replay runs, and such an ask answers nothing. A
  SNAPSHOT is no evidence, since a replayed one and a live relay look the
  same; one that covers the message's entries moves the watermark past them.
  A counted message whose later group lapsed while the receiver waited for
  a key has those entries counted once it may count again. A message given
  up whose entries a snapshot covers is forgotten, its entries counted. A part at an entry already counted for its message is
  ignored; a part at a new entry asks once more at most in the message's
  life, from that entry. Asks go out at most every 10 s and six times in
  ten minutes awake. A receiver holds at most four unfinished
  messages per sender connection (dropping that connection's oldest first)
  and 128 messages or 64 MiB in all, counting each message's part-slot list
  (dropping from the sender holding the most first); a dropped message
  lapses the same way. Without indexes (amendment H) it takes no snapshot
  while any message is incomplete. A sender sends every part of a message
  again on each new connection, acknowledged or not, and starts again from
  the first part when more than 100 s passed since its previous part went
  out, on whichever of its clocks moved further. That is below the
  receivers' two minutes less a margin for delivery, and above the minute a
  hidden tab's throttled timers can take between parts. Receivers ignore a
  part they already hold. A message is its
  sender's: receivers put parts together per (sender peer id, message id),
  so a part under another sender's id starts a message of its own and can
  neither complete nor replace someone else's. Through 0.5.6 the id alone
  named a message. A 0.5.6 or earlier sender that reconnects mid-message
  sends only its unacknowledged parts, from a new peer id, which a receiver
  keying by sender cannot complete; a 0.6.0 server turns such clients away
  at JOIN (see 4016 and the version refusal above), and those before 0.5.0
  never split a message, so none shares a room with receivers that key by
  sender and sends parts this way.

The server writes DOC_ACK straight to the sender's socket rather than through
its outbound queue, so a queue full of log replay cannot cost a client its
acks. An ack is not authenticated: a hostile server can acknowledge an update
and then discard it. That is no new power (it holds the log and can drop
anything), and it is the same exposure every relayed frame already has.

**F · RESTART_NOTICE (0x15).** Rooms live only in memory, so stopping the
process ends every room, and a redeploy used to do that mid-session with no
warning. On SIGTERM, with anyone connected, the server sends `{in_secs}` to
every open room and waits that long (`RUNA_SHUTDOWN_GRACE_SECS`, default 60)
before stopping, so people can export. A peer that joins during the countdown
receives the notice straight after JOIN_ACK, with the seconds left. Room
creation answers 503 `{"code":"RESTARTING"}` until the process stops. The wait
ends early if everyone disconnects, and a second signal ends it at once. With
nobody connected the server stops immediately. The notice is server-authored
and unauthenticated, like every server event: a hostile server could announce a
restart that never comes, but it could end a room at any moment regardless.

**G · PING (0x17) and PONG (0x18).** Acks (amendment E) cover a connection
something is being sent on. One that died while nobody typed sent nothing that
could go unacknowledged, so it was noticed at the next keystroke, and until
then the page showed the room as connected while everyone else's edits went
nowhere.

- A client that sends `heartbeat: true` in JOIN has it echoed in JOIN_ACK, and
  may then send PING. The server answers each with PONG, written straight to
  the socket like DOC_ACK. A client pings every 15 seconds and abandons a
  connection whose PONG is 10 seconds late.
- PONG carries the room's current roster. JOIN_ACK was the only full roster a
  client ever received, so a client that missed a PEER_JOIN or PEER_LEAVE kept
  the wrong one until it reconnected. The roster is read in the same task that
  writes the PONG, so no older view of it can arrive after a newer one; the
  client applies the difference through the same handlers as the events it
  missed. Like every roster, it is a server claim and is treated as a hint.
- PING on a connection that did not ask is still a protocol error.
- A PING is also what keeps a quiet connection from being closed as idle
  (4015, after three minutes without a complete message). Browsers slow the
  timers of a background tab, and three minutes leaves room for that.
- The server answers a PING only while the connection is a live member of the
  room. A connection the room has dropped (a full queue, see "Flow limits") is
  not answered, so its client does not take a socket that is on its way out
  for a live one.
- Any frame from the server shows the connection is alive, so a client gives
  up on a PING only once nothing at all has arrived for 10 seconds.
- HELD (0x19), server to client, JSON `{held_ms}`. While the room's budget
  holds a frame a connection sent (see "Flow limits"), the server reads nothing
  more from that connection, so an ack, or the PONG for a PING sent behind
  that frame, waits too. Once a frame has been held for a second the server
  says so with HELD, and again every three seconds while the hold lasts.
  `held_ms` is how long it has been held. The same goes for an EVICT_COMMIT
  that waits for its signature checks (amendment K). HELD is written straight to the
  socket, is charged to no budget and is never queued, so it cannot fill a
  queue. It goes only to a connection that asked for `heartbeat`. A client
  then counts its ack and PING deadlines from the latest HELD instead of from
  when it sent, so a connection that is only waiting its turn behind someone
  else's flood is not given up for dead. Each pending thing counts from no
  later than two minutes (the longest vote) after a fixed moment, and nothing
  restarts that: an unanswered PING from when it was sent, the oldest
  unacknowledged frame from when it became the oldest (each part of a long
  paste waits its turn after the one before). So a server that kept sending
  HELD and never took anything cannot hold a page on that connection for
  good with anything in flight, whatever else it answers. HELD is not
  otherwise a sign of life: with nothing in flight, the PING's deadline is
  reset by any other frame from the server but never by HELD, so a server
  that answers nothing but HELD loses the page after the same two minutes.
  A client that predates HELD ignores it:
  released clients up to and including 0.5.6 read an unknown frame type,
  find nothing to do with it and drop it, as they do any frame they cannot
  place. The server turns those of them that ask for `heartbeat` away (4016 or
  4004, above), and tells the older ones nothing.

**H · Log indexes on relayed updates.** A snapshot tells the server which log
index it covers, and the server discards everything below it. The client could
only estimate that index from its own stored updates, which undercounts by
every update anyone else wrote, and once a member with fewer of its own became
the snapshotter, its estimate fell below the previous snapshot and the server
refused it, since a snapshot may never move backwards. Compaction then stopped
for the life of the room, and a long session filled its log until edits were
refused.

- A client that sends `indexed: true` in JOIN has it echoed in JOIN_ACK, and
  every DOC_UPDATE relayed to it, live or replayed, arrives as
  `header(32) ‖ sender(16) ‖ index(u64 BE) ‖ body`. Other frame types, and
  connections that did not ask, keep the plain envelope.
- The client counts an entry once its content is in the document: applied,
  its own and acknowledged (DOC_ACK already carries the index), or covered by
  a snapshot it applied. An entry nobody can decrypt counts as well, since
  nothing will ever read it. A part of a split update counts when the whole
  update has been applied, or when the update has lapsed twice (amendment
  E), so an incomplete one holds back every snapshot after its first part
  only while it may still complete. Through 0.5.6 a part given up was never
  counted, and held the watermark for the room's life. The snapshot index is
  the length of the unbroken run from zero, and sync requests resume from
  it. An entry under an epoch the client holds no key for yet is not
  counted; once the key arrives, the client asks for the log again from its
  watermark.
- The index is written by the server and is outside the AEAD. A server that
  lied about it could make a snapshot cover entries the client never saw, and
  those would be lost. That is no new power, since it holds the log and can drop any
  entry anyway.

**I · RESTART_TICKET (0x16), log ids, and rooms that outlive a restart.**
Amendment F gave people a minute's warning before a restart ended their room.
But the people in a room still hold everything that matters, the document
and the key, so the room need not end at all. What stopped it coming back was
the new process: it had never heard of the room, and a client that could
declare one into existence could squat any id or name, or bring back a room its
members had shredded.

- With `RUNA_RESTART_KEY` set (64 hex characters, the same for the stopping
  and the starting process), RESTART_NOTICE says `handover: true`. When the
  countdown ends, every member of every active room is sent RESTART_TICKET and
  its connection is closed with 1012. The ticket is the old process vouching
  for the room at the moment it stopped: HMAC-SHA-256 under the key, over its
  id, name, creation time, TTL and extension, KDF parameters and salt,
  verifier and config blob, with an expiry ten minutes on.
- Issued at the very end, not with the warning, so a room shredded during the
  countdown leaves nobody holding a way back. That includes one shredded while
  the tickets are going out: its members are handed none, and one whose PURGE
  is still queued behind a backlog is sent that in place of the ticket. The
  one gap is a member who was written their ticket a moment before the last
  ack landed. Nothing is written to disk: the key is configuration, and the
  tickets live in members' tabs.
- From the moment the tickets start going out, the stopping process takes
  nobody in. A new socket is closed with 1012 before anything on it is read,
  the same for every room id, and a JOIN for a room whose ticket has been
  issued is closed with 1012 too. A client keeps its ticket across a JOIN_ACK
  that carries the `log_id` it held when the ticket arrived, and drops it only
  on a JOIN_ACK with a new one, so a JOIN_ACK from the stopping process cannot
  cost it the ticket. Before the fix for audit H1 (December 2026) the stopping
  process kept taking JOINs for up to three seconds while any connection was
  open, and a page that reconnected in that time joined the frozen room,
  dropped its ticket and reached the next process with nothing to present.
- A client presenting its ticket before a JOIN (below) that is answered 503
  or 429 waits and presents it again, with the ticket kept, rather than
  joining. A presentation gets 8 s to be answered, and one that never reached
  a server lets the JOIN go ahead as before.
- A member whose JOIN is refused with 4001 while holding a ticket presents it
  to `POST /api/rooms/restore {ticket}`. 201 means restored (or, below,
  replaced) and 200 means another member got there first; either way it
  joins again. 400 or 410 mean
  the room is not coming back (a bad or expired ticket, a room shredded or
  expired in the new process, an absolute TTL that ran out during the
  restart, or no key); 409 means its name was taken in between; 429 and 503
  are retried for up to nine minutes. The ticket's contents must pass exactly
  the validation a new room's would, under the new process's configuration.
- A process with a restart key refuses to create named rooms for the first
  60 s after it starts, with 503 `{"code":"RESTARTING"}`, the answer a create
  gets during a restart countdown. Members' pages back off while the server
  is down, so they can take seconds to present their tickets, and someone
  polling `POST /api/rooms/named` could otherwise take a shared room's name
  first and make every member's restore fail with 409. Restores are not held,
  and neither are unlisted rooms, whose ids the server chooses.
- JOIN_ACK carries `log_id`, random per room instance. A restored room keeps
  its id and has a new, empty log, so a member that sees `log_id` change
  replaces everything it had queued with its whole document and resyncs from
  zero. Yjs merges every member's copy and drops what repeats. A member that
  was offline at the restart and has no ticket catches up the same way once
  anyone has restored the room.
- Such a member can get to the new process before anyone holding a ticket, and
  is then refused with 4001. A client that has been in the room, holds no
  ticket and was not told that the room ended keeps its text and tries to join
  again every 15 to 16 seconds until a minute has passed since the first
  refusal, then takes the room as gone. That is at most five JOINs a minute,
  the room's own limit. Through 0.5.6 it took the first refusal as final and
  dropped the text seconds before the room was back. A first JOIN refused with
  4001 is final as before. A client that lost its connection during a vote to
  remove someone or change the link keeps its text even then (amendment K).
- A restored room's idle clocks start at the restore: its last edit and the
  moment its last member left count from then. (Who a shred waits for after a
  restore is in amendment A.) So a room that ends after a stretch with no
  edits, with someone connected at every restart, lives past that stretch if
  restarts come more often than it. This is deliberate. A ticket describes
  the room only as it stood when it was issued, and one issued after a commit
  (below) would overstate the idle time once people had written after it, so
  carrying the idle time over could end a room people were writing in.
  Restarts are the operator's, not something a member can cause.
- Only members connected when the process stopped are handed tickets. A room
  with nobody in it at that moment still ends, as before.
- Every ticket is issued first, then all of them are handed out at once. A
  ticket does not join the back of its member's outbound queue: the
  connection's writer takes it next, ahead of everything queued, and throws
  the queue away, since the room on the next process starts empty and every
  page sends its whole copy again. The exception is an EVICT_COMMIT
  (amendment K) still in the queue, which is sent first: the ticket is for the
  room after that change, and the commit holds the member's only copy of the
  new link or passphrase. Before the audit of December 2026 (MR-2) it was
  thrown away with the rest, and that member was then refused by the room
  their own ticket brought back. A frame the socket has already begun to
  take is finished first, so no frame is cut, and what the operating system
  has already buffered for the socket still arrives ahead of the ticket. The
  process waits up to 2 s for the writers to write the tickets, all members at
  the same time, so the whole handover takes at most that long however many
  members are slow, and a room counts as handed over once a writer has
  written one of its tickets. A writer that has not got there by then keeps
  trying while the process waits up to 3 s for connections to close. Before
  the fix for audit S4 (December 2026) members were waited for one at a time,
  so members whose queues were kept full could delay every room after theirs
  past the service's stop timeout. Before the fix for audit T2 (December 2026)
  the ticket went to the back of the queue, so a member on a slow link behind
  a backlog (someone else's flood, or a large paste) was still being sent the
  backlog when the process exited and got no ticket, while the handover
  counted the room as handed over because the ticket had been queued.
- Tickets are bearer tokens for recreating a room, not for entering one: the
  restored room holds the old verifier, so joining still takes the key.
- The newest ticket wins (audit S6, December 2026). A process remembers the
  `issued` of the ticket each room was restored from. A ticket for a live room
  restored from a ticket issued earlier replaces that room: the response is
  201, the room takes the newer ticket's verifier, salt, config blob, expiry
  and epochs with a new, empty log, and every connection to the old room is
  closed with 1012, so the member joins again with what it holds. A ticket
  whose `issued` is the same (every ticket from one stop carries the same
  moment) or earlier changes nothing and gets 200. A room created in this
  process is never replaced. A room ended in this process refuses every
  ticket issued no later than the newest ticket it had (the one it was
  restored from, or one issued after a commit, below), and a ticket from a
  later stop brings it back like any other. A client holding a ticket from a
  restart close presents it before its next JOIN, not only after a 4001, so a
  newer ticket wins even when the older one's way in still opens the room.
  `issued` is the stopping process's clock in whole seconds, and a ticket
  issued up to 60 s in the future is accepted, so a clock that steps backwards
  between stops can rank an earlier stop's tickets as newer. A tombstone's age
  is kept on the monotonic clock while a ticket's expiry is read off the wall
  clock, so a tombstone that is due is dropped only once the wall clock is
  also past the expiry of every ticket it refuses (its newest `issued` plus
  ten minutes); until then it is kept and looked at again 15 minutes later. A
  wall clock that steps back while a tombstone is alive therefore cannot let
  a ticket outlive it. Before the second restart audit (December 2026) a step
  back of more than about four minutes could.
- For its first 60 seconds a room brought back by a ticket takes no removal
  and no link change (amendment K). An EVICT_REQUEST in that time is neither
  recorded nor relayed, so it opens no vote and holds no key change, and every
  EVICT_COMMIT is dropped. Members' pages come back within about 20 seconds of
  the process being up, so by the end of the minute whoever holds a newer
  ticket has had time to present it. Before the audit of December 2026 (MR-1)
  someone removed from the room could present the ticket they had kept, join
  alone, and change the link on their own vote. The server then issued a
  ticket for their copy of the room (below) that ranked above the one the
  members who stayed held, so theirs got 200 instead of replacing the room,
  and their key was refused. The minute is the one that shared names are held
  for, and it starts again when a newer ticket replaces the room.
- A process keeps a tombstone for 15 minutes, longer than any ticket it could
  refuse can still be presented (ten minutes from `issued`, which may be up to
  a minute ahead), and then drops it. Live rooms and tombstones together are
  capped (64 per allowed room, at least 65,536); at the cap the process
  refuses new rooms with 503 rather than drop a tombstone early, which would
  let a held ticket undo a shred. A restore is held only to the cap on live
  rooms, since the room was live a moment before in the process that stopped.
- After a commit (amendment K: a removal or a link change), in a room that
  has had a ticket issued in the last ten minutes plus a minute for clock
  skew (the one it was restored from, or one issued since), the server sends
  every member who approved it a RESTART_TICKET for the room's new state
  right behind it (audit T1, December 2026). A connection that arrived during
  the vote gets neither the commit nor the ticket and is closed (amendment K):
  both hold the new verifier and salt, which are enough to guess a passphrase
  offline (audit MR-3). This is not a handover: the voters' connections stay
  open, and the room keeps moving. A client takes it like any other ticket, keeps it across a JOIN_ACK with the same `log_id`, and
  presents it before its next JOIN as above, so after a crash the members
  who stayed hold a ticket newer than one a removed member kept from the
  restart before. Tickets rank by `issued`, then by `seq`, a count that a
  ticket carries only when the room has already had one in the same second
  (left out when 0). Every ticket a process issues for one room ranks above
  any the room has had, and `issued` is never set ahead of the clock to get
  there: before review R1 (December 2026) each ticket in the same second
  took the next second, so eighty fast link changes put `issued` 80 s ahead,
  and the next process refused the handover ticket as from the future. A
  process compares a ticket with the newest one the room has had, not only
  the one it was restored from: a ticket ranked at or below it neither
  replaces the live room (200) nor brings back a room that ended here. A
  step after the commit is not carried by its ticket: after a commit, then a
  step, then a crash, the room comes back at the commit's epoch, and pages
  that hold the later epoch show "server-behind" until they are reloaded. A
  room made in this process has had no ticket, so a commit in it hands out
  none.
- A tombstone lives only in the process that ended the room. If that process
  stops within ten minutes of the stop before it, the next process accepts
  the earlier stop's tickets for a room that was shredded in between, and the
  room comes back empty under its old way in. That cannot be refused without
  writing to disk. If the room's shared name was used for a new room in
  between, both rooms' tickets name it, and the newer ticket has it. A restore
  that finds its name held by a room brought back from an older ticket ends
  that room, whose connections are closed with 1012 and whose tickets get 410
  from then on, and takes the name. Before the audit of December 2026 (MR-4)
  whichever ticket came first kept the name, and the other room's members got
  409. A room created in this process keeps its name against any ticket.

**J · Epochs, EPOCH_KEY (0x20) and key agreement.** The epoch field and the
EPOCH_KEY frame type were in the first version of this protocol with nothing
behind them. This amendment gives them meaning. What rotation claims is in the
threat model's section on key rotation.

*Key schedule.* A room's root is what it has always been: the link and
passphrase material, from which `auth`, `content` and `fp` are derived. Epoch
0 uses that `content` key, so a room that never rotates is unchanged. Next to it
every member derives `chain_0 = HKDF(ikm, room_salt, "runa/v1/chain")`. To move
from epoch n to n+1, a member draws a 32-byte random `epoch_secret` and every
member computes, with `chain_n` as the HKDF key and the secret as the salt:

```
content_{n+1} = HKDF(chain_n, salt = epoch_secret, info = "runa/v1/epoch/content")   AES-256-GCM
chain_{n+1}   = HKDF(chain_n, salt = epoch_secret, info = "runa/v1/epoch/chain")
confirm_{n+1} = HKDF(chain_{n+1}, info = "runa/v1/epoch/confirm")                      16 bytes
```

Each frame is encrypted under the content key of the epoch in its header. A
sender's nonce session and counter prefix are drawn fresh for every new key.
A replayed log legitimately spans several epochs, so a client reads stored
entries (DOC_UPDATE, SNAPSHOT) under whichever epoch's key it holds. It drops
live-only frames (AWARENESS and the SHRED frames) from before the overlap
window with the stale-epoch warning, and drops frames from an epoch it does not
hold yet without counting them, since it will read them from the log once it
has the key.

*Key agreement.* JOIN carries `kx_pubkey`, an ECDH P-256 public key made for
this session (65-byte uncompressed point, base64), and `kx_sig`, the session's
signature over `"runa/v1/kx" || room_id || kx_pubkey`. Every peer uses P-256
for this, whatever its signing algorithm, because two peers on different
curves could not agree a key. The server checks only their lengths and that
the key starts with 0x04, and relays both in JOIN_ACK's roster, PEER_JOIN and
PONG. A receiver verifies `kx_sig` against the roster's signing key for that
peer and treats a peer whose signature fails as one it cannot send keys to.

A client that predates this amendment sends neither field and can never be
handed a key. Restart tickets keep such tabs open across a deploy, so the
server keeps them out of any room whose key has changed: a JOIN without
`kx_pubkey` into a room whose epoch differs from its root epoch is refused
with ERROR 4005, and when a room's epoch advances, every connection in it that
joined without `kx_pubkey` is sent ERROR 4005 and closed with code 4005. Left
in, such a client would lose its edits without saying so, and after a
reconnect it would label frames with the room's epoch while encrypting them
under the root key, which the person who left still holds. A room that has
never rotated admits it as before.

The key that wraps a secret for one recipient is
`HKDF(ECDH(own kx, their kx), salt = room_id || epoch (u32 BE), info = "runa/v1/epoch-wrap" || sender_peer_id || recipient_peer_id)`,
used with AES-256-GCM, a random 12-byte IV, and the frame's 32-byte header as
AAD.

*EPOCH_KEY body.* It is not encrypted under the content key, since a newcomer
does not have the current one. It is `len (u32 BE) || cbor || sig`, where `cbor`
is a canonical CBOR map:

```
{ "kind":    "step" | "handover",
  "from":    u32,          the epoch the sender was in
  "to":      u32,          equal to the header epoch
  "root":    u32,          the epoch of the room's current root
  "sender":  bstr(16),     must equal the relay envelope's sender
  "roster":  bstr(32),     the sender's roster hash, as for shred votes
  "confirm": bstr(16),     confirm_to; one value for every recipient
  "wraps":   [ { "p": bstr(16) peer id, "iv": bstr(12), "ct": bstr } ] }
```

and `sig` is the sender's signature over `"runa/v1/epoch-key" || header (32 B) || cbor`.
A step's wrap holds the new `epoch_secret`. A handover's wrap holds the secrets
from `root + 1` to `to`, concatenated in order, so the newcomer derives every
epoch from its own link or passphrase. A handover is addressed to one
newcomer and carries exactly one wrap, of at most 8192 secrets; a room that has
rotated more often than that since its root can no longer be joined, which at
one rotation per 5 seconds takes over eleven hours of continuous departures.
A receiver checks the signature against its roster, unwraps its own entry,
derives, and compares `confirm`. A frame
that fails any of these is refused, and the refusal is shown. The roster it
checks against is the one it held when the frame arrived, not when its turn
came: the server relays a frame before the PEER_LEAVE of a sender that closes
straight after sending it, and a member still applies what the server applied.
A step from a sender that roster did not list is refused and shown. It also
compares the roster hash with that roster: a mismatch is shown as a warning that someone may
be hidden from the room, but does not stop the step, because two honest peers
can briefly disagree about a departure that is still in flight.

*When a room rotates.* In a Highest-security room, a peer that has been gone
for 60 seconds starts a step, as does any peer gone ten minutes after a restart
notice that promised a handover. A peer that comes back with the same signing
key in that time does not, and several departures inside one window make one
step. The step is sent by the remaining peer with the lowest `joined_at_seq`;
if none has arrived 15 seconds after the deadline, the next one in that order
sends it. Everyday rooms do not start steps, though their clients accept one.
After a step, the peer the server lets snapshot (the lowest `joined_at_seq`)
sends a snapshot under the new key as soon as it can, and keeps trying on its
regular snapshot timer until one has been sent at the new epoch. In a quiet
room that can wait for the next edit, so "soon" means once anything new is
written.

A client whose JOIN_ACK has no `root_epoch` is talking to a server that
predates this amendment, which neither moves the epoch nor echoes steps. It
sends no steps and ignores any it receives.

*Newcomers.* JOIN_ACK carries `root_epoch`. A newcomer whose JOIN_ACK says
`epoch == root_epoch` derives its keys as it always has. Otherwise the member
with the lowest `joined_at_seq` sends it a handover when it sees the PEER_JOIN,
and each later member in that order sends its own 10 seconds after the one
before it. A member stops waiting for its turn once a live frame from the
newcomer opens under the room's current key, which only a handover or a step
could have given it; a tab that was waiting for a handover sends a presence
frame as soon as it has the key, so in practice one or two handovers are sent.
Seeing another member's handover for the newcomer does not stop a member's
own: it cannot open someone else's wrap, so it cannot tell whether that one
opens, and a member who sent one that does not open, under the room's real
`confirm`, would otherwise keep the newcomer out without anyone being told. A
newcomer that never sends a frame is handed the keys once by every member,
one every 10 seconds. A member that reconnects cannot rely on having seen
every PEER_JOIN, so it schedules a handover for every member its JOIN_ACK
lists whose signing key it has not seen before. A second handover is
harmless: the newcomer applies the first that opens and matches its
`confirm`, shows any that does not open as refused while it is still waiting,
and ignores the rest once it holds the epoch, unless their `confirm`
disagrees with the one it applied.

A handover's `confirm` is chosen by its sender, so a member who holds the link
could hand a newcomer secrets that match a confirm it made up. Any other member
who sees a handover for someone else whose `confirm` differs from its own for
that epoch shows the handover as refused, and still sends its own if it was
going to.

*Server rules.*

- An EPOCH_KEY whose header epoch is one above the room's advances the room,
  atomically, so the first such frame wins. A later step for the same epoch
  then matches the room's epoch and is relayed like a handover, and every
  client ignores it, because a step must name the epoch after the one the
  client holds. A client that the winning step left out is waiting for a
  handover, and ignores every step for the epoch it is waiting for or an
  earlier one, so a losing step that happens to include it cannot put it on
  a key nobody else holds. Advances are refused for 5 seconds after the last
  one, at `u32::MAX`, and while an open removal request holds the room
  (amendment K). An accepted step is relayed to every peer *including its sender*,
  and every peer, the sender too, moves to the new epoch when that copy
  arrives, so the server's order is the only order. A refused step is dropped
  without an answer; its sender applies whichever step does arrive. A header
  epoch equal to the room's is a handover and is relayed to the other peers.
  Anything else is dropped.
- For 30 seconds after an advance, encrypted frames from the previous epoch
  are still accepted, so edits already in flight land. After that, an
  encrypted frame (DOC_UPDATE, SNAPSHOT, AWARENESS, the SHRED frames) from an
  earlier epoch is refused, and so is one from a later epoch than the room's: a
  DOC_UPDATE is not stored, and a sender that asked for acks gets
  `{ok: false, epoch}`; any other frame is dropped, and its sender gets ERROR
  4006. A client refused this way reconnects, which resends everything not yet
  stored, and waits for a handover if it does not hold the room's current key.
  An honest client is refused only when it is more than 30 seconds behind, and
  then it has no newer key to resend with. A SNAPSHOT is stored only at the
  room's epoch: one from the epoch just left, inside the overlap, is dropped
  without an answer, because the member that steps is usually the one that
  snapshots; one from any other epoch gets ERROR 4006.
- PING, TTL_EXTEND, PURGE_ACK and DOC_SYNC_REQ carry no ciphertext and are
  never refused for their epoch. Server-authored frames still carry epoch 0.
- Restart tickets cover `epoch` and `root_epoch`. A ticket from a process that
  predates this amendment has neither, and restores the room at 0. Once the
  server has begun issuing a room's tickets it refuses every further step for
  that room, so a ticket holds the epoch its members hold.

Every rotation is visible to the server: it relays the frame and moves the
epoch. It already saw the departure that caused it. The secret itself reaches
only the peers it was wrapped for.

**K · Removing someone and changing the link: EVICT_* (0x23 to 0x26) and
re-roots.** Amendment J changes a Highest-security room's key when someone
leaves, but the person who left still holds the link or passphrase and can come
back. This amendment lets the room take that away. The members agree on a new
link or passphrase; the server replaces the room's verifier, salt and sealed
config at once; and the key schedule starts again from the new root. Naming
nobody changes the link without removing anyone, which is the only remedy an
everyday room has against someone who once had its link. What this claims is in
the threat model's section on removing someone.

*Who decides.* Every member present except the person being removed must
approve: the UNANIMOUS policy of the shred machine, with the target left out of
the count. "The target" is the named peer and any other connection in the
roster holding the same signing key: the target is that key, whichever of its
connections is listed. Every approval names that key as well as
the peer, so the server recognises all of those connections too. Any one of
the members who must approve can stop it by refusing, and a request nobody
settles fails at its deadline (60 seconds by default, at most two minutes).
The request also fails when its proposer or any member whose approval it
needs leaves, and when the room re-roots during the vote, since every
signature names the room's root epoch. An EPOCH_KEY step does not end a vote,
on a member or on the server: a step does not move the root, and a member that
approved before a step does not vote again. While a request's hold is open the
server applies no step (the hold, below), and honest members hold their own
steps while any request is open. A step that leaves a member without a wrap
still ends a vote that needs that member, because the member joins again to be
handed the key and the vote fails when its old connection leaves. Under the
hold that can happen only with a step applied before the request passed, or
once the hold has ended or when the request started none; a request made after
everyone the step left out has joined again can go ahead. A server that does
not hold steps lets the target end every vote this way. The target leaving
does not stop it: the room still moves to the new way in, and a connection the
target opens again is never given it.

Several requests can be open at once. A member holds at most one open request
from each signing key and at most eight in all, its own included, and refuses a
request past either bound as busy. The bound is by signing key, not by
connection: several connections under one key share one place, whichever of
them sent the request. It may make a request while other members' requests are
open, as long as no request from its own signing key is, and it may vote on
others' requests while its own is open. Each request is its own vote, with its own
frozen roster, deadline, approvals and wait for the commit, and everything above
holds for each of them; a vote, a cancel and a commit are matched to their
request by its id. A commit moves the root, so it ends every other open request
the way a re-root ends a vote, and a proposer wipes the new way in it kept for a
request that ended. A member that approved two requests applies whichever commit
the server relays first; the other then names a root the room has left and is
refused. So a target that keeps a request of its own open, from one connection
or from several under its signing key, or opens and cancels requests in a loop,
takes one place at each member and cannot stop anyone else's request; it can
only make prompts come and go. The target can still block its
own removal another way: a connection it opened under another signing key before
the request is a member whose approval is needed like any other, so it can
refuse or leave, and eight such identities can fill every place a member holds.
A connection that presents no signing key, which the server accepts, is in
every request's list like anyone else, can never approve, and fails the vote
when it leaves, so it blocks a removal the same way. Connections that come and
go under other signing keys, or under none, also change every member's roster
hash, so a stream of them can delay a request or keep it from starting, as any
join or leave during a request can. Connections under the target's own key
cannot, the named one included, because the roster hash leaves them out and a
member takes a request whose named connection has gone.
The threat model states what follows from this.

*The new way in.* The proposer makes it before asking. For a private room it is
a new 32-byte link secret and a new 16-byte salt. For a shared-name room it is a
passphrase the proposer typed or generated, held to the same strength check as
a new room's, with a new salt, run through Argon2id; the name does not change.
From it the proposer derives a complete new root exactly as for a new room
(`auth`, `content`, `fp`, and `chain_0` of amendment J), the new verifier
`SHA-256(auth)`, and `confirm` from the new chain key, and seals the room's
config again under the new content key.

*EVICT_REQUEST, EVICT_VOTE, EVICT_CANCEL.* These are encrypted under the
current epoch's content key like the SHRED frames, relayed to the other
members, held to the room's epoch like any frame that carries ciphertext, and
never stored. When an EVICT_REQUEST passes through, the server records, for
its sender, the time and the join sequence number the next peer would get. It
cannot read the request, so the record is that sender's most recent request;
one sender's request never replaces another's. In the first 60 seconds after a
restart ticket brings a room back it records and relays no request (amendment
I). JOIN_ACK says how much of that is left in `removal_wait_secs`, whole seconds
rounded up, and leaves the field out when the room takes requests. A page that
got one does not ask until it has passed, and says why; it believes at most 60
seconds, and nothing that is not a positive number. A page that does not know
the field asks and is not told: its vote runs out as unanswered, or, when
nobody else had to approve, its commit is not echoed. A record counts for 150
seconds. A step leaves these records as they are, and a re-root clears them
all. For each connected member the server also notes when its latest
EVICT_VOTE passed, as a count of the requests and votes the room has seen
rather than a time. It cannot read whether a vote approves or refuses, or
which request it answers.

*The hold.* An EVICT_REQUEST from a connected sender also holds key changes in
the room. For 150 seconds from when it passes, the server applies no EPOCH_KEY
step (a header epoch one above the room's) and drops it without an answer, as
it drops a step that lost to another. A handover is relayed as before, and an
EVICT_COMMIT is not held. A sender's hold ends early when a commit is applied,
when that sender sends an EVICT_CANCEL (the server cannot read which request
it cancels), or when that sender's connection leaves or is closed. A member
sends EVICT_CANCEL only to withdraw a request of its own, so a request that is
refused, expires or fails holds steps for the whole 150 seconds. The room is
held while any sender's hold is open. Each connection's requests hold the room
for at most 300 seconds in any 900: a request starts a hold only if the time
that connection's holds covered in the last 750 seconds, plus 150, is at most
300. The allowance is kept per connection, by peer id: a member that connects
again starts with a new one, and each of its connections has its own, so a
member with several connections can hold steps back without a gap. A
request beyond that is still relayed and recorded, and starts no hold. For
each connected sender the server keeps the start and end of each of its holds
that can still count toward that bound, at most 16 (a request from a sender
that already has 16 starts no hold either), and forgets them when the sender
leaves. A member whose step was dropped sends it again 15 seconds after its last
send, as it does after any step that is not echoed, so a held step lands up to
about 15 seconds after the hold ends.

The plaintexts of EVICT_REQUEST, EVICT_VOTE and EVICT_CANCEL are canonical
CBOR maps:

```
EVICT_REQUEST { "type": "EVICT_REQUEST", "id": bstr(16),
                "epoch": u32           the room's root epoch, not its current one,
                "target": bstr(16)     peer id, all zero for a link change,
                "targetKey": bstr      the target's signing key as sent in its JOIN,
                                       empty for a link change,
                "commitment": bstr(32) to the new verifier, below,
                "roster": bstr(32)     SHA-256 of the canonical roster bytes
                                       of the roster without the target,
                "policy": "UNANIMOUS",
                "deadline": u32        milliseconds, at most 120 000,
                "sig": bstr(64) }
EVICT_VOTE    { "type": "EVICT_VOTE", "id": bstr(16), "vote": "APPROVE" | "REJECT",
                "sig": bstr(64) for APPROVE, empty for REJECT }
EVICT_CANCEL  { "type": "EVICT_CANCEL", "id": bstr(16) }
```

An approval, the proposer's included (its `sig` in the request), is a signature
by the voter's session key over this fixed statement:

```
"runa/v1/evict" || room_id (16) || id (16) || root (u32 BE)
  || target peer id (16, zero for none)
  || target key digest (32, zero for none)
  || voter peer id (16) || commitment (32)

commitment = SHA-256( "runa/v1/evict-way" || room_id (16)
                      || new verifier (32) || opening (32) )
```

The proposer draws `opening` as 32 random bytes for each request and keeps it
until its commit, whose clear part names it and the verifier. The person being
removed can read every frame of the vote, as a member, and the new salt is
served to anyone who looks up a shared name. The verifier would be the last
thing they need to try passphrases offline, so nothing sent before the commit
holds it or anything it can be tested against, and the commit goes to the
voters alone (audit SC-4, December 2026). The commitment still binds: a commit
cannot name another way in than the one people approved.

`root` is the room's root epoch when the request was made, which the request
carries as its `epoch`. A step does not move it, so an approval survives a
step; every re-root moves it, so no approval can be used again after one. The
target key digest is SHA-256 of the request's `targetKey`: the target's
signing key in the raw form it sent in its JOIN, 32 bytes for Ed25519 or the
65-byte uncompressed point for P-256. A link change names neither, and both
fields are all zero.

A member accepts a request only from a member in its roster, only if the root
it names is the root of its own keyring, only if its `targetKey` is a valid
signing key that the proposer does not hold, only if the named peer, when it is
listed, is listed under that key, with a roster hash equal to its own, with
itself in that roster under its own signing key, and with a valid signature
over the digest of the target's key. It signs an approval only over that same
digest. It counts an approval only from a member whose approval the request
needs, and only once. A REJECT carries no signature: the relay's sender
envelope already binds who sent it, and under UNANIMOUS any member can block by
not answering. A cancel counts only from the proposer. A member never makes a
request whose deadline is zero or over 120 000 milliseconds, and refuses one it
receives.

The target is its signing key, for presence as for everything else, as the
server holds it. A member takes a request whose named peer is not in its
roster: the named connection may have left while the request was on its way,
and another connection under the same key taken its place. The proposer names
a connection listed under the key when it asks (the one the person chose, if
it is still listed), and refuses to ask when no connection holds the key.
A request whose key no listed connection holds removes nobody who is present.
It still needs the approval of everyone listed, so it does little more than a
link change, which everyone must also approve. The one difference is that a
connection under that key arriving during the vote is closed with 4014 when
the commit lands and is told it was removed, where after a link change it
would be told it was left out; either way it loses access. Each member is
shown the handle of the key it names and is told, in the prompt and in the
notice after the commit, that nobody in the room held that key when the
request arrived, since a handle is short enough for a proposer to grind a key
whose handle looks like a present member's.

The roster hash a request carries, and the one each member compares it with,
covers the roster without the target: the canonical roster bytes of the shred
machine, taken over every entry except the named peer and every other entry
holding the target's signing key. That is exactly the list the request
freezes as the members whose approval it needs. A link change names nobody and
covers every entry. So connections the target opens and closes under its own
signing key while a request is made or read, the named one included, change
neither the proposer's hash nor any member's, and cannot keep a request from
starting; they never vote anyway. Anyone else joining or leaving between the
proposer's snapshot and a member's check still changes the hash, and that
member refuses the request. The proposer sends nothing if its roster without
the target changes while it builds the request. The server reads no roster
hash, and its own count already leaves out every connection holding the
target's key.

*EVICT_COMMIT.* Once every approval is in, the proposer sends EVICT_COMMIT
with the room's current epoch, the one it holds, in the header. If it applies
a step while its commit has been sent and not echoed, it builds the commit
again for the new epoch (a new header, a new `root` in the tail, the wraps
sealed again, a new signature) and sends it again, at most three times for
one vote. The approvals are reused as they are, since they name the room's
root, which a step does not move. Its body is a clear part the server reads,
then a tail it does not:

```
id (16) || target (16, zero for none) || target key digest (32, zero for none)
  || verifier (32) || opening (32) || salt (16)
  || config_len (u32 BE) || config_blob || n (u8, 1 to 32)
  || n × ( voter peer id (16) || sig_len (u8, always 64) || sig (64) )
  || tail

tail = canonical CBOR { "root": u32, "sender": bstr(16), "confirm": bstr(16),
                        "wraps": [ { "p": bstr(16), "iv": bstr(12), "ct": bstr } ],
                        "sig": bstr(64) }
```

`root` is the header epoch plus one, and `sender` must equal the relay's sender
envelope. There is one wrap for each member who approved, other than the
proposer: someone who arrived during the vote is not wrapped, and needs the new
link or passphrase from a member. Each wrap seals the canonical CBOR map
`{ "kind": "link" | "pass", "secret": bstr(32), "salt": bstr(16), "phrase": tstr }`:
the link secret or the passphrase's Argon2id output, the new salt, and the
passphrase as typed (empty for a link). It is sealed under the wrap key of
amendment J at epoch `root`, with AES-256-GCM, a random 12-byte IV and the
frame's 32-byte header as AAD. The header's frame type keeps a commit's wraps
apart from a step's. `sig` is the proposer's signature over
`"runa/v1/evict-commit" || header (32) || clear part || the tail's CBOR without "sig"`.

A commit holds at most 32 votes, so a room with more members than that who have
to approve cannot remove anyone or change its link. The default room limit is 32
peers, and only a server configured for more can reach this.

*Server rules.* The server reads the clear part and nothing after it. Before
anything else it refuses a clear part that names a target peer but no key
digest, or a digest but no peer, a verifier whose bytes are all the same, as at
room creation, and a config larger than a new room's. In one step with the
room's epoch and peer list locked, the same lock as an EPOCH_KEY step, it then
makes every check that needs no signature: the room was not brought back by a
restart ticket less than 60 seconds ago; the header epoch equals the room's
current epoch; the new verifier differs from the room's current one, since a
commit always makes a new way in and one that kept the old link would let
whoever it shut out come back under that link; the sender is one of the voters; a request from the sender was
recorded within the last 150 seconds; the named target, if it is still
connected, holds the signing key whose digest the clear part names; the voters
are distinct, connected, not the target, and connected before that request
passed; every member of that request's cohort is among them; and every voter
but the sender has had an EVICT_VOTE relayed since that request. The last rule
keeps a proposer from using, in a later request, an approval it collected for
one that was refused or ran out: the signature alone stays good until the next
re-root (audit MP-3, December 2026). The sender's own approval is in its
request. An honest proposer has every vote through the server before it can
build its commit, and a commit sent again after a step counts against the same
request and the same votes. The cohort is
every connection that is connected now, was connected before that request
passed, and is not the target. To the server the target is every connection
whose signing key has the digest the clear part names, as well as the named
peer: none of them may vote, and none is in the cohort. Connections opened
after the request neither vote nor are waited for, and a member of the cohort
that has disconnected is no longer waited for. A commit that fails any of these
costs no signature check. The signatures are then paid for from an allowance
the connection earns by being in the room: four checks a second, none on
joining, and at most 64 saved up, which is a full commit and the same one again
after a step. A commit the allowance does not cover yet is not dropped. It
waits, for eight seconds at most (32 votes from someone who has only just
joined), its page is told with HELD (amendment G), and it goes through every
check above again when its turn comes. Nothing here is shared between
connections, so nobody can use up anyone else's allowance, whatever address
they share, and connecting again only starts it from nothing (reviews of
December 2026: a budget that came back full with each connection gave one
address 1,600 checks a second, and a budget for the whole address let a
stranger there stop every removal at it).

The server then rebuilds each voter's statement from the clear part, with the
target's peer id and key digest exactly as the clear part gives them, with the
commitment computed again from the clear part's verifier and opening, and with
the room's root epoch, so a vote that names any other root, or a commit that
names any other way in, fails. It checks
every signature against the signing key that voter sent in its JOIN: Ed25519
with strict verification, or ECDSA P-256 over SHA-256 in WebCrypto's 64-byte
r||s form with a high s accepted, since WebCrypto does not normalise s.
Finally, locked again, it repeats every check above, and requires the room's
root epoch to be the one the statements were rebuilt with and every voter to
still hold the key it signed with. A named target that is no longer connected
does not stop the commit, and a connection of the target's that is still open
is recognised by its key. Once it has begun issuing the room's restart tickets
(amendment I) it refuses every commit, as it does every step, so a ticket
brings back the room its members hold the key to. If all of that holds, it
replaces the verifier, salt and config, moves the room to the next epoch and
makes that epoch its root, sends ERROR 4014 to every connection of the target's
that is still open and closes each of them with 4014, closes any connection
without a key-agreement key as a step does, sends ERROR 4017 to every other
connection that is not one of the voters and closes it with 4017, and relays
the commit to the voters, its sender included. A connection that is not one of
the voters joined during the vote. It holds no key the room opens with any
more, and it may be a second one of the target's, opened under another signing
key once the target saw the vote start. Left in the room, it was in the roster
of every later vote and shred and could answer none of them, and it could send
a key step that wraps for nobody, which makes every member's page join again,
and change the link on its own approval while they were out (audit SC-3 and
SR-1, December 2026). It is not sent the commit, whose clear part names the
new verifier and salt. All of these connections are out of the room's peer
list before the locks are released, and every frame is acted on only for a
sender still in that list, checked under the same lock as the action, so
nothing one of them had on its way (a step, a request, a commit of its own, a
purge ack) can land after the commit. Anything else is dropped without an answer;
a proposer whose commit is not echoed within 10 seconds of its first send gives
up. A commit is not held to the five-second spacing between steps, since the
signatures of the whole cohort already limit it, but it starts that spacing for
the next step. From then on every reader of the room's verifier, salt and
config sees the new values: JOIN, JOIN_ACK, room metadata, name resolution and
restart tickets. A JOIN whose key was checked just before a commit is refused
with 4001, so nobody holding the old key slips in beside it. Frames from a
connection that is being closed are ignored.

Two commits for the same epoch, or a commit and a step, are decided by the
room in the order they arrive: the first moves the epoch, and the other then
names an epoch the room has left. While the commit's sender's hold is open no
step is applied, so a commit loses to a step only once that hold has ended or
when its request started none. A commit that loses to a step is sent again for
the new epoch, as described above. A step that loses to a commit names the
room's new epoch and is relayed like a handover, which every member that has
applied the commit ignores. In a room of two, either member can remove
the other, and whichever commit arrives first wins.

*Members.* A member applies a commit only for a request it saw, opened and
still holds a record of, and only if, one at a time with every EPOCH_KEY it
receives: the sender signed it, under the key the roster listed for it when
the commit arrived (the sender may have left since), and is one of the voters; its target and target
key digest are those of that request, the digest being SHA-256 of its `targetKey`,
and its verifier and opening give that request's commitment; its header epoch
is the epoch this member holds, and the root that request named is still this member's root; its votes cover exactly the members
the policy needed (the roster the request froze, without every entry holding
the target's signing key), each with a valid signature; its own wrap opens; the
way in is of the room's kind, a link for a room entered by link and a
passphrase for a shared name; a passphrase clears the create form's strength
check (a heuristic estimate of at least 50 bits, `estimatePassphrase`, whose
patterns the threat model lists; proposer and members run the same function),
can be typed back exactly as shown (composed form, single U+0020 spaces
and none at either end, no control, format, private-use, unassigned or
separator characters, no unpaired surrogates), and runs through Argon2id, with the way in's salt, to the very secret the
way in carries, since everything else below derives from that secret alone and
would accept a passphrase that never opens the room; the way in derives the
verifier and salt the clear part names and the `confirm` in the tail; and the
new config opens under the new content key with the same
expiry and security level. It then starts its keyring again at `root` from the
new root, keeping the keys of earlier epochs until the server says its log holds nothing
sealed under them (`older_root`, below) and the overlap has passed. If anything
sealed under the new root reached it while it was still checking the commit,
which takes seconds where Argon2id runs, it asks for the log again from its
watermark. It
uses the new `auth` key for every later JOIN, and shows the new link or
passphrase once, with the new fingerprint and a prompt to compare it again. An
everyday private room replaces the key the tab keeps for a refresh. It then
sees to it that the document is saved under the new root, as the next section
describes. A re-root settles the departures this member has noted (amendment J),
since nobody who left before it was handed the new way in, with one exception:
a departure of the commit's sender or of a member the commit carries a wrap
for. Such a member holds the new root, and its PEER_LEAVE can arrive while the
commit is still on its way or being checked, so its departure keeps its
deadline and a step follows, as for any other departure. The departure of any
other connection that was listed when the commit arrived needs no step,
whenever it is reported. That is decided per connection and not per signing
key, so someone who was removed, is given the new link and joins again under
the same key counts as a departure when they leave. Once the overlap after the re-root has passed, every member drops a live
DOC_UPDATE whose header epoch is below its root epoch. It tells a sync response
apart by index, against the log length the server gave in JOIN_ACK, so a server
that lies about its log can still pass such entries as a sync response, and it
can relay a SNAPSHOT under the old root, until the member has forgotten the old
root's keys. A commit ends any open shred vote. A commit that fails a check is
refused and shown, and the member then stops as one that was left out does,
described below: the server had applied the commit before it relayed it, so the
member's old key opens nothing any more (audit SC-2, December 2026). The one
fault that does not stop it is a commit that lost a race here to another one
already applied. A device that cannot run Argon2id, a phone short of memory
say, cannot check a new passphrase and stops the same way, and is told that it
was left out, not that a check failed. A member left without a wrap cannot
follow and stops, as described below; one offline at the commit finds its next JOIN refused with
4001, and either needs the new link or passphrase from someone who was there. If
its connection went while a vote it had approved, or asked for, was open, the
4001 may mean that the vote passed, and the same code answers a room that is
gone. The same is so of a vote that ended there without a commit at most 30
seconds before it last heard from the server, unless it ended in a refusal, a
withdrawal, someone leaving, or an approval that was never sent. Such a member
asks again for a minute like any other (amendment I), then stops as one that
was left out does, keeps the document on screen read-only, and says that either
the way in has changed or the room is gone and that it can't tell which. A
fixed deadline still ends its copy. It lets the text go after the minute, as
others do, if it had approved or asked for a shred in that room at any time.
Joining again settles the matter: the old way in still opens the room, and the
vote cannot pass without the connection that has gone. A
member that joined during the vote is told by 4017, without the commit. A
commit signed by a voter for an epoch above the one this member holds means the
room moved where it cannot follow: it says it was left out. The server cannot
check what it cannot read, so it may already have applied a commit a member
refuses: a proposer holding every approval can send one whose wraps or config
the members refuse, and the server applies it. Those members cannot follow
either.

A member that never saw the request, saw it but did not open it, or no longer
holds a record of it never applies the commit, never opens a wrap in it and
leaves its keyring as it is. In an honest room every member wrapped for
approved the request, so such a member is never one of them. It checks only
what a dishonest commit can fail: the sender signed the commit, is listed in
its roster, and is one of the voters; if the named target peer is still
listed, the target key digest is SHA-256 of the signing key the roster shows
for it; every voter still listed in its roster has a valid signature over the
statement under the key the roster shows for it; and no voter holds the key
the commit names as the target's, no voter is this member, and the voters are
distinct. Whether the votes cover its current roster does not matter, since
people can join during a vote and a voter can leave while the commit is on
its way. If all of that holds, it says it was removed when the commit names
its own signing key or peer id, and otherwise says it was left out. A commit
that fails one of those checks is refused and shown. A tab that was left out
stops its connection and does not reconnect, as a removed one does, keeps its
document on screen read-only, and refuses to propose; a restart carry-over
does not bring it back. A member's record of the requests it saw is bounded:
it lets go of requests it did not open before settled ones, the oldest first,
never of a request whose vote is open, nor of the proposer's own commit kept
for a late echo, and of all of them when the root moves. A step leaves that
record and the open votes as they are.

*The document under the new root.* A re-root starts a new key chain, so someone
who has only the new link or passphrase can open nothing the log held before
it. Until a snapshot sealed under the new root covers all of that, they are
missing text, and if the last member who was there for the change leaves first,
nobody can give it to them (audit SC-1, December 2026).

- The server keeps track of whether its log holds anything sealed under an
  epoch below the room's root, a snapshot or an update. An update sealed under
  the old key can still land inside the overlap, behind a snapshot that does
  not hold it. It says so as `older_root` in JOIN_ACK and in every PONG. It
  refuses a snapshot sealed below the root.
- While `older_root` is true, it takes a snapshot under the new root from any
  member, not only the elected one, if it covers everything sealed before the
  root. That ends it, so there is one such snapshot for each time the log comes
  to hold older entries. A refused snapshot's ERROR 4005 is sent before the
  PONG for a PING that came after it.
- Every member that applied the re-root owes the room that snapshot until the
  server says `older_root: false`. It owes it again whenever it reads an entry
  sealed below the root, or an ack for one of its own. The first member in join
  order offers one as soon as it has applied the commit, whether or not
  anything is new since the last snapshot and however recently it joined, then
  sends a PING and reads the answer. It looks every second, and offers another
  when that covers more of what was sealed before the root than the last one
  did. One the server refused goes out again after 1, 2, 4 seconds and so on
  up to 5 minutes; one it took that was not enough goes out again after 5
  minutes. A member's offers together stay under 128 KiB a second on average.
- Every other member offers one only once its own copy covers every entry it
  knows was sealed before the root, and only once its turn has come. The turns
  count from when that was last so. Each of the first five places after the
  first waits 3 seconds, and the time the document takes at 128 KiB a second,
  longer than the one before it. Each later place waits 1 second, and the time
  it takes at 1 MiB a second. Before it offers, the member asks with a PING
  whether one is still needed. So one member sends at a time where that is
  possible, and another takes over when the first has left, is slow, or joined
  with the new link and has none of the text.
- A split update that never completes holds the watermark at its first part,
  and so this snapshot with it. From 62 seconds after a member applied the
  re-root (the overlap, and the time a room at its full rate takes to pass on
  the largest log), it counts the entries of incomplete messages that lie
  below the end of what was sealed before the root, whoever goes on sending
  parts of them. It does so only once it has read every entry up to that point
  and holds the part each of those carried, so it never counts a message that
  is whole in the log; for an entry it lacks it asks the log again, within
  the limits on asking. It keeps the parts. If the rest comes later the message
  is applied as usual, and the elected member then sends a snapshot, since the
  last one covered those entries without their text. A sender that is relayed
  a snapshot covering parts of a message it is still sending sends that
  message again from its first part, so that someone who has only the new link
  gets all of it.
- While it owes one, a member shows a line that asks the person to keep the
  tab open, and the page asks before it closes. A document that no longer fits
  in one frame cannot be saved this way, and the line then says that people
  with the new link will not see it.
- A client that is relayed an entry or a snapshot sealed below the root it
  opened the room with holds no key for it and never will. It does not count
  the entry as taken in, so it never sends a snapshot that covers it, and it
  says that earlier text is missing until a snapshot under its root has covered
  the entry. If a restart brings the room back first (amendment I), the new log
  has none of that text and no such entry either. The client then goes on
  saying so until the first update or snapshot from another client arrives,
  since each one sends its whole document as it comes back. That client can be
  a newcomer missing the same text, and then the line goes too soon.

*The removed member.* Its client stops reconnecting on 4014 and says it was
removed. Every connection still open under its signing key gets 4014, the
named one and any it had opened again under a new peer id alike, since the
server knows them by the key the votes name. A client that sees a commit whose
target key digest is that of its own signing key, or whose target is its own
peer id, stops and says it was removed in the same way, whether or not a 4014
reached it first, once the commit has passed the checks above; one that fails
them is refused and shown. Its old link or passphrase now fails
with 4001, like a wrong one.

*Joining a re-rooted room.* JOIN_ACK's `root_epoch` is the epoch the current
link opens. A client whose keys have not moved since it derived them treats
them as that epoch's root. A newcomer to a room that has stepped since its last
re-root is handed the secrets from that root on, as amendment J describes; a
handover's `root` names it.

Every re-root is visible to the server, and so is who voted for it: it checks
the signatures. It learns nothing about the new link or passphrase.

All amendments keep the invariant that matters: the server never learns
anything about document content.
