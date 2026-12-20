# RÚNA Threat Model

This document defines exactly what RÚNA claims to defend against. Any
security claim elsewhere in the product or its marketing must be consistent
with it. Where a claim conflicts with this document, this document wins.

## Assets, ranked

1. **Document plaintext.** The only thing that truly matters.
2. **Content encryption key material.** Compromise equals asset 1.
3. **Room passphrase.** Reused passwords make this worse than it looks.
4. **Participation metadata.** Who connected, when, from where, for how long.
5. **Document existence and shape.** Length, edit cadence, peer count.

## Adversaries

| ID | Adversary | Capability assumed | In scope |
|---|---|---|---|
| A1 | Passive network observer | Reads all traffic, cannot break TLS | Yes |
| A2 | Honest-but-curious server operator | Full server RAM, disk, logs, process memory | Yes |
| A3 | Malicious server operator | A2 plus can modify relayed messages, forge peers, drop votes, and serve modified JS | Partially. See the honest limits below. |
| A4 | Hostile peer in the room | Has the key and the plaintext, wants to break others or persist the doc | Partially. See the honest limits below. |
| A5 | Off-path attacker with the room URL but not the passphrase | Online guessing only | Yes |
| A6 | Attacker with post-hoc access to the server host | Cold RAM, swap, core dumps, disk | Yes, best effort. See "Known limits" below. |
| A7 | Attacker with access to a peer's endpoint | Malware, screen capture, keylogger | **No.** Out of scope. |
| A8 | Global adversary doing traffic correlation | Timing and volume analysis across the network | **No.** Use Tor, and the server's onion address where it has one. |

## What RÚNA actually defends against

- **A1:** TLS plus a second, independent layer of AES-256-GCM. Even a full TLS
  compromise yields ciphertext.
- **A2:** The server holds ciphertext, a 32-byte auth verifier, and connection
  state. There is no key material to steal, because none is ever sent.
- **A5:** Argon2id at 64 MiB makes offline attack expensive, and there is no
  offline attack surface anyway because the verifier is a SHA-256 of a 256-bit
  random-equivalent value. Online guessing is rate-limited and locked out.
- **A6:** No disk persistence, `mlock` on secret buffers, core dumps disabled,
  `panic = "abort"`, and explicit zeroization on drop.

## The honest limit: a malicious server can serve you bad JavaScript

This is the unfixable weakness of every browser-delivered E2EE application,
including Signal's web clients, CryptPad, and every "encrypted pastebin" ever
shipped. If the server decides to serve a targeted user a modified bundle that
exfiltrates the key, the user's browser will run it, and no amount of clever
protocol design inside that bundle helps.

What can be done, and what RÚNA does:

- Zero third-party script origins. No CDN, no analytics, no hosted fonts.
- Strict CSP with `script-src 'self' 'wasm-unsafe-eval'`: scripts only from
  this origin, WebAssembly allowed to compile because Argon2id needs it, `eval`
  still forbidden, and Subresource Integrity on every asset.
- Trusted Types enforced, with the policy allow-list naming only `default` and
  the nine policies monaco-editor creates. **Honest limit:** the `default`
  policy's `createHTML` is a pass-through compatibility shim for Monaco's own
  DOM writes. It is not a sanitiser. The control that protects document
  content is `rehype-sanitize` in `web/src/render/pipeline.ts`. What the
  `default` policy does enforce is `createScriptURL`, which is restricted to
  same-origin URLs.
- Reproducible builds, with the SHA-256 of the release bundle published in the
  git tag and served at `/version`.
- Release binaries, their SBOMs and the container image signed with `cosign`,
  keyless.
- Every third-party GitHub Action pinned to a full commit SHA, so moving a
  tag upstream cannot change what runs in the release job that holds the
  signing identity and the GHCR push token.
- A self-host path that is one `docker run`, documented as the answer for
  anyone whose threat model includes the operator.

What must **not** be done: claim this problem is solved.

## The honest limit: nonce separation rests on 64 bits

Every peer in a room encrypts under the same AES-256-GCM key. The only thing
keeping two of them off the same nonce is the 12-byte `sess || counter`, of
which 8 bytes are random per session (a 4-byte session id and a 4-byte counter
prefix). Nonce reuse in GCM is not a degradation but a total break: the XOR of
the two plaintexts falls out and the authentication key leaks.

64 bits puts the birthday bound past 2^32 sessions, which is far beyond any
room's lifetime. It is not, however, the 96 bits a random-nonce scheme would
give, and it is worth knowing which number the guarantee rests on. Widening the
session id is a wire-format change and is deferred to a protocol revision.

The counter never restarts within a session: a client that rebuilt its cipher
mid-connection would replay nonces, which is why JOIN_ACK re-labels the sender
in place and is accepted only once per connection.

## The honest limit: consensus shred is not a confidentiality control

Any peer who can read the document already has the plaintext in their browser.
They can copy it, screenshot it, or leave a tab open. Shred removes the shared
live copy and destroys the keys. It does not and cannot reach into another
person's machine.

What consensus shred is actually good for:

- Preventing accidental or unilateral destruction of shared work.
- Making the server's copy provably unrecoverable, since it never had keys.
- Giving a group a clear, agreed, observable moment of "this is over."

The UI says this in plain words at the moment of first use, once, not in a
terms page nobody reads.

### And consensus is a guarantee against your peers, not against the server

Worth stating outright, because the premises are elsewhere in this document and
the conclusion was not.

A shred vote is a signed object, and each receiver checks the signature against
the public key its roster holds for the claimed signer. That roster comes from
the server: `JOIN_ACK` on joining, `PEER_JOIN` afterwards. A3 already says a
malicious operator can "forge peers"; this is what that costs. Substitute your
own key for every peer, sign a request and a vote from each, and you have a
unanimous decision nobody took, which destroys the shared copy and runs the
wipe in every connected browser.

It grants a hostile operator no capability they lacked. They hold the log and
can drop it; they can disconnect everyone; they can refuse to relay. Destroying
a room is something they could already do more simply. And confidentiality is
untouched either way: the server never holds a key, so forging a vote reveals
nothing.

What it means is narrower and worth being precise about. "Everyone must agree"
is enforced by cryptography against your fellow occupants: a shred needs the
approval of every member present when it is asked for, a peer in the room
cannot shred alone unless it can keep the others out of the room for longer
than 30 seconds (see below), and it cannot forge your approval. Someone who
joins under several identities, or opens several tabs, counts as several
members. Each of them has to agree and each of them can refuse, but nothing
lets extra tabs outvote anyone, because a shred is never decided by counting
heads. Against whoever runs the server it is enforced by nothing, because they
are the one telling you who the peers are.

The server's half of that is the purge cohort (PROTOCOL.md, amendment A). It
waits for an ack from every connection the latest shred request reached, and
it does not wait for someone who arrived after it, because they never saw the
vote. If any of those connections has gone, whether by a reload, a network
blip or someone leaving, or if anyone left in the 30 seconds before the
request or kept being turned away from the full room since, it waits for everyone connected instead, so a member who reloads or
drops cannot be left out of a vote. A purge that would complete less than 30
seconds after someone left without acking waits until that is 30 seconds old,
and then needs everyone connected, so a member cannot make the server drop the
others and ack before they are back. A member the server drops counts as
leaving until its connection has actually closed, which the server does at
once, so a slow link that takes a long time to close does not eat into those
30 seconds. The server cannot read a request, so
three edges remain. A member alone in the room when it sends a request, with
nobody having left in the 30 seconds before or kept being turned away from
the full room since, can purge the room alone for the
next three minutes, even if others join in that time; after three minutes the
request no longer counts. Someone who can keep the others out for longer than
30 seconds, by using up the connections their address or the whole server may
hold, can purge without them. Filling the room's own slots does not do it:
pushing someone out counts as someone leaving, and while they keep being
turned away because the room is full, the purge keeps waiting. Someone turned
away from a full room when nobody has left holds nothing back. And anyone with the link can keep a room open
that everyone else voted to shred, by sending a request of their own during
the vote, as a member present at the vote can by approving and never
acknowledging. The others' pages wipe and the server's copy stays. That copy
is readable only with the link the person already holds, but it outlives the
promise that the room is gone.

Those rules ask who is present, so they hold only if one member cannot push
another out of the room. From 0.2.0-rc.2 through 0.5.4 one could. The server
drops a member whose outgoing queue is full, each connection had its own
sending limit, and a room takes 32 connections, so a member with extra tabs
or scripted connections could send that many bursts at once, fill a slower
member's queue, and have the server drop them. With them out, the flooder's
connections were everyone present: they could approve a shred nobody had
asked for, keep the room full while the member tried to come back, or change
the room's link on their own votes. Now a room has one sending budget shared
by all of its connections (PROTOCOL.md, "Flow limits"), so extra connections
add nothing to what reaches anyone else, and joins pay for the join and leave
notices every member receives, so connecting and disconnecting over and over
adds nothing either. A frame over budget waits on its sender's connection
rather than closing anyone, and waiting frames are served in turn, shared
evenly between client addresses and then between one address's connections:
31 connections from one address get one address's share. A small frame from
someone who has sent little lately (an edit, a vote, a cancel, a join) goes
next whatever the flood sends: measured on the shipped settings under 31
connections flooding whole 1 MiB frames, from one address or 31, it waits 0
to 4 ms. A large frame (a paste, or the snapshot the longest member takes)
waits about what its share takes to carry it, not for as long as the flood
runs: under 31 connections sending small frames, 0.1 seconds for 64 KiB and
3 seconds for a whole 1 MiB snapshot when the flood comes from another
address, and 1.9 and 31 seconds when it comes from the member's own address
(an office, or the onion service). The server keeps the longest such wait
under 100 seconds by capping the room's size. While a
connection's frame waits for more than a second, the server tells its page so
every few seconds, and the page counts its acknowledgement and heartbeat
deadlines from the latest of those notices rather than giving the connection
up, for up to two minutes for each frame from when it becomes the oldest
waiting, so a member busy sending something large stays in the room and in
its votes. A page from before 0.6.0 does not understand those notices, so the
server turns it away until it is reloaded (PROTOCOL.md, 4016 and 4004): otherwise a
member flooding the room could make such a page give up during a link change
and change the link without it.
Presence frames are skipped for a member whose queue is busy rather than
getting them dropped, and presence and log replay may fill only half of a
queue, so the edits and removal frames behind them fit.

What is left is a member whose link is slower than what one room may send
(1 MiB a second by default). The server drops a member who cannot keep up
with the frames it must deliver, such as edits, rather than slow the whole
room down to that member, so a flooder sending edits at the room's budget can
still push such a member out, and so can an honest paste on a busy day. Once
out, that member is a newcomer to any vote that was running, and a link
change or removal decided in the meantime leaves them out. The purge does
not: the server waits for a dropped member to come back as described above.
Changing that tradeoff would mean letting one slow reader hold back everyone
else's edits, and it is not made here. Someone with many client addresses
(many IPv6 ranges, or many Tor circuits) still gets a share per address, so
a member who keeps sending large frames against them gets one share among
that many.

If that distinction matters for your use, the mitigation is the same as for
every other A3 risk: run the server yourself. Nothing in the protocol can fix
it, because a peer's identity has to arrive from somewhere, and on a first
visit that somewhere is the relay.

## Key rotation protects against people who have left, within limits

A room starts with one content key, derived from its link or passphrase. In a
Highest-security room the key changes when someone leaves. Once a peer has been
gone for 60 seconds (ten minutes during a server restart, so everyone has time
to reconnect), the remaining peer who has been connected longest draws a new
256-bit secret. It wraps that secret separately for each remaining peer, under
a key agreed with that peer's session key, and sends it. Everything written
after that is encrypted under a key the departed peer never receives, apart
from what a member who has not yet received the new key sends in the 30
seconds the server still accepts the old one. The design is in PROTOCOL
amendment J.

What that buys is narrow, so here it is exactly:

- **It stops someone who left from reading on quietly.** Without rotation, a
  departed peer who kept the key could read everything written afterwards from
  ciphertext alone, if a colluding operator or a captured stream gave it to
  them. With rotation, that ciphertext is useless to them.
- **It does not stop them coming back.** They still hold the link or the
  passphrase, so they can rejoin, appear in the peer list like anyone else, and
  be handed the current key. Rotation turns silent reading into a visible
  return. Removing them, described below, is what takes the link or passphrase
  away.
- **It gives no backward secrecy.** A departed peer keeps everything they saw
  while they were there.
- **Everyday rooms do not rotate when someone leaves.** An everyday room
  promises that its link opens it later, and a rotated room cannot keep that
  promise: what was written after a rotation can be opened only through someone
  who is still in the room. A Highest room accepts that cost. If everyone leaves
  after a rotation, the link no longer opens what was written since, and the
  room tells the next person who arrives. A server that strips an everyday
  room's sealed configuration makes it behave as Highest, so it rotates; that
  costs availability, not confidentiality, and the server could delete the room
  anyway.
- **A vote to remove someone holds key changes back.** While a request to
  remove someone or change the link is open, the server applies no key change,
  for up to 150 seconds. The server counts the limit on that per connection:
  one connection's requests can hold the room for at most 300 seconds in any
  900, but someone who reconnects starts with a fresh allowance, and each of
  their connections has its own, so several connections can hold key changes
  back without a gap for as long as they keep asking. A request is withdrawn
  only when the person who asked cancels it, so a vote that is refused, runs
  out or fails holds key changes for the whole 150 seconds. If someone leaves
  during a hold, the key changes within about 15 seconds of the hold ending
  and of the last open request ending, since the people in the room also hold
  their own key changes while any request is open, so a member can let a
  person who left read on for that long. Any member
  could already pass them the new key itself.
- **A tab opened before key rotation existed is kept out once the key has
  changed.** It cannot be handed a new key, so the server refuses it with a
  version error. The older page does not explain that error: it keeps trying to
  connect until it is reloaded. Left in, it would lose its edits without saying
  so, or write them under the original key.

A peer who joins after a rotation still gets the whole history. A member who is
present hands them the secrets drawn since the room began, and they derive each
key from their own link or passphrase. Until that happens, the room shows them
that it is waiting for a member.

Every rotation is signed, and it carries a confirmation value that each
recipient recomputes from the key it derived. A peer who hands different
members different secrets fails that check. Someone without the link cannot
hand a newcomer false secrets either, because they cannot compute the
confirmation. A member who holds the link can: the newcomer would then hold
keys nobody else has, and nothing would open. Other members who see that
handover notice that its confirmation does not match their own, say so, and
send their own, and the newcomer shows that the two disagree. It keeps the
first set it applied, though, so it has to reload to recover. A rotation that
fails is refused and shown, and the room stops working until people leave it.
Only a member or the server can cause that, and either could already disrupt a
room.

Against the server, rotation holds as long as the server does not collude with
the departed peer. Each new key comes from the secret mixed into a chain that
starts at the link or passphrase, which the server never sees, so intercepting
a wrapped secret gives the server nothing on its own. But the session keys that
secrets are wrapped to arrive in the peer list, and the server supplies that
list. A server working with a departed peer can put its own key in place of a
member's and pass the new secret on. The two-word handles in the room are
derived from session keys, but they are short enough for a server to find a key
that produces the same handle, so comparing them does not catch this. A
server can also hold a rotation back by never relaying it: the member rotating
keeps trying, and nothing tells anyone that the change is overdue. As
everywhere in this document, nothing here helps against a server that serves
bad JavaScript, and running the server yourself is the answer to both.

### Removing someone, and changing the link

Rotation on a departure leaves the person who left holding the link or the
passphrase. Removing them takes it away. The person who asks has already made
the replacement: a new link, or for a shared-name room a passphrase they typed
or generated, held to the same strength check as a new room's. Everyone else in
the room has to approve, any one of them can refuse, and a vote that nobody
settles fails after a minute. The app always sets a minute and offers no choice;
two minutes is the longest the protocol allows. The server checks this too: it
applies the change only when everyone the request was put to has approved. Once
everyone has approved, each member receives the new link or passphrase sealed to
them alone, the server replaces what it checks a JOIN against, and the room's
key starts again from the new link or passphrase. Changing the link is the same
vote with nobody removed. It is what an everyday room can do about someone who
once had its link, since an everyday room does not change its key when people
leave. The design is in PROTOCOL amendment K.

What that buys, exactly:

- **The removed person cannot come back with what they had.** Their old link
  or passphrase is refused like a wrong one, and their page says they were
  removed. Every connection holding their signing key is left out of the vote
  and of the new link, and closed, as well as the one that was named: every
  vote names that key, so the server recognises those connections too. If
  someone sends them the new one, they can come back, visibly.
- **They cannot read what is written afterwards**, unless someone gives them
  the new link or passphrase, or a dishonest server helps them (below).
- **It gives no backward secrecy.** They keep everything they saw.
- **Anyone not connected at that moment, or who arrived during the vote, is cut
  off too.** Their link stops working, and they need the new one from someone
  who was there. Another member cannot make someone "not connected" by
  flooding the room unless that person's link is slower than what the room
  may send: see the shred section above on the room's sending budget. Each member is shown the new link or passphrase once, with a
  reminder to send it to anyone who should still be here. Each member checks
  a new passphrase before showing it: that it opens the room and that it can
  be typed back exactly. Letters from another script that look like Latin ones
  pass that check, so copying the passphrase is safer than retyping it. A tab that was away
  when the way in changed comes back with the old link or passphrase, is
  refused, and shows the same "this room is gone" page as for an expired room.
  The page cannot tell the two apart, so the person needs the new one from
  someone who was there.
- **A member follows a change only for a request it saw**, in a roster that
  lists it under its own signing key. A member that did not see the request
  checks what it can and is told it was left out. Its tab then stops
  connecting, as a removed one does, and keeps what it already had on screen,
  read-only.
- **A hostile member can stall a removal.** Any member other than the person
  being removed can refuse, which is the point of the rule. A member can also
  make a vote fail, or make the others wait until a vote's deadline, by
  sending requests that cannot pass or by asking and then never sending the
  change once everyone has agreed. Nothing changes when that happens, and
  nobody is removed either.
- **A tab running an older version cannot vote.** A tab opened before this
  release has no key-agreement key and does not understand the vote, so while
  one is connected no removal or link change can pass; it has to be reloaded
  first.
- **Until the change lands, the person being removed is still a member.**
  They can see that a vote has started, because the kind of each frame is
  visible to everyone in the room. They read everything written until the
  change, and they can vote on other things. Nobody asks for their approval,
  and it would not count if they gave it. They cannot change the room's key
  while the vote is open, because the server holds key changes while a request
  to remove someone is open, within the limits below. What they can still do is change the key
  just before a vote starts and leave someone out of the new key on purpose.
  That person's tab joins again to be handed the key, and a vote asked for
  before it has done so fails when its old connection leaves; the next request
  can go ahead once it has. The hold lasts at most 150 seconds, and one
  connection's requests get it for at most 300 seconds in any 900, so a vote
  asked for from the same tab past that runs without it and can be stopped
  that way. A server that does not hold key changes lets them do it during any
  vote, and then they can make every vote fail; the remedy then is a new room.
  A member can also send a key change just before a vote starts that hands one
  of the people who will approve a copy of the new key they cannot open. If
  that person approves and the change lands, their tab is told it was left
  out and stops. That needs blind timing, because nobody sees a request
  before the server has noted it.

  Their own requests don't let them block it. A member holds several requests
  open at once, at most one from each signing key and eight in all, so their
  requests take one place however many tabs they open under their key, and
  anyone else can still ask to remove them. Someone whose own request is open
  can still answer everyone else's. If they keep a request of their own open,
  or open and cancel requests in a loop, what they get is prompts that appear
  and disappear for everyone else, and key changes held back for as long as
  they keep a request open, because the people in the room hold their own key
  changes while any request is open, whatever the server's limits. The room
  can see it happening, because the same person keeps asking.

  A member who is determined to stay can still block their own removal, and it
  doesn't depend on timing. They can join under a second identity before anyone
  asks. That second identity is a member, its approval is needed, and it can
  refuse or leave. Neither identity can then be removed without the other's
  approval, and eight identities can each keep a request open and fill every
  place a member holds. A copy of another member's public key can refuse or
  leave the same way, though it cannot open a request because it cannot sign
  one, and it looks like that member's second tab. A connection that presents
  no signing key at all, which the server accepts, blocks it the same way: it
  is on every request's list of people, it can never approve, and the vote
  fails when it leaves. Connections that come and go under other signing keys,
  or under none, change the list of people every member checks a request
  against, so a stream of joins and leaves can delay a request or keep one
  from starting until it stops, the same as anyone arriving or leaving at the
  wrong moment. Opening and closing connections under their own key doesn't
  do that, even when it's the connection the request names: a request's list
  leaves out every connection holding the key of the person it would remove,
  since none of those are asked, and the people in the room take a request
  whose named connection has gone, because the person being removed is their
  key and not one connection. So removal by unanimous vote works against
  someone who only uses their own identity, however many connections they
  open and close under it, and it doesn't work against a member who is
  determined to stay and joins or churns under other identities or with no
  key at all. What a removal guarantees
  once it lands is unchanged: the removed person's old link or passphrase no
  longer opens the room, and nothing written afterwards reaches them. Changing
  the link while the unwanted person isn't connected isn't affected by any of
  this, because someone who isn't connected has no vote.
- **Someone being removed cannot dodge it by reconnecting: a new connection is
  not given the new link.** The room changes its link whether or not they are
  still connected, and only the people who approved receive the new one.
- **Connections opened after a vote started are not asked.** The server checks
  that everyone who was connected when the request passed through it, and is
  still connected, approved, so nobody can hold the vote down by opening
  connections once it has begun. Connections the person being removed holds
  under their own signing key are never asked. Connections they opened under
  other keys before anyone asked show in the room as extra people, have to be
  asked too, and can refuse, as described above. Several connections that share
  one signing key, other than the removed person's, are each asked separately.
  The server cannot read a request, so it counts a commit against its sender's
  latest one: a member who asked while alone in the room could, within 150
  seconds, change the link with their own approval alone, and everyone who
  arrived since would be left out. That is no more than a member can already do
  to a room by breaking its key.
- **A copy of someone's signing key counts as them.** A JOIN carries no proof
  that the connection holds the private half of the signing key it presents,
  so the server treats a connection that presents a copy of someone's public
  key as that person. Removing either of them closes both.
- **A removed person can delay the notice that they left.** A removed peer
  that stops reading its own socket holds its connection slot until TCP gives
  up, and the others are told it left only then. A removed peer whose outgoing
  queue was already full at the commit is closed without the 4014 code, and
  the notice that it left carries no reason; an error already queued for it
  can be the one it receives.
- **In a room of two, either person can remove the other.** Whichever change
  reaches the server first wins.
- **The room's fingerprint changes.** Anyone who compared it before should
  compare the new one.

Against the server:

- **It checks the votes itself**, against the signing key each voter joined
  with, and changes nothing unless everyone who was connected when the request
  passed through it and is still connected, apart from every connection
  holding the removed person's signing key, signed. Members hold the vote to
  the same rule, and also end it if anyone whose approval it needs leaves. It
  also holds key changes while a request is open, so the person being removed
  cannot end the vote by changing the room's key, within the limits above. In
  exchange the server learns which connections voted to remove which, and
  when.
- **It cannot check what it cannot read.** Someone who holds everyone's
  approval can still send a change whose sealed copies or new settings the
  others refuse. The server applies it, and the people who refused are left
  out with what they already had, as if they had left to start a new room.
- **It never sees the new link or passphrase.** Each member's copy is sealed
  under a key agreed with the person who asked, as with rotation, and the same
  limit applies: a server working with the removed person can put its own
  key-agreement key in place of a member's in the peer list, open that member's
  copy and pass the new link on. Comparing the new fingerprint does not catch
  this, because the fingerprint comes from the link itself.
- **A server that will not enforce a removal** can keep accepting the old link,
  or keep the removed person's connection open. They still cannot read anything
  written under the new key without the substitution above. Such a server can
  also pass the removed person's edits under the old key to the others. Once
  the overlap after the change has passed, members drop those relayed as live
  edits, but a server that lies about its log can still present them as part
  of a catch-up, until each member has forgotten the old key.
- **Nothing stops a member who stays from passing the new link on.** Removal
  protects the room from the person removed, not from the people who keep their
  place.

As everywhere in this document, none of this holds against a server that
serves bad JavaScript.

## Metadata the server unavoidably learns

| Leak | Why | Mitigation |
|---|---|---|
| Your IP address | It is a TCP connection | Never logged, and neither is any text a client sends: room ids, names and request ids stay out of the log too. Rate limits hold only a keyed pseudonym (HMAC under a key drawn at startup and never written), dropped about one limiter window after you go quiet; a restart makes every earlier pseudonym unlinkable. Whoever captures the live process holds the key too and can test a suspected address, so this bounds exposure in time rather than removing it. Over Tor the server never learns an address at all; through an onion service each circuit is limited on its own, and no forwarded-for header is believed there |
| That a room exists and when | Routing | Unlisted room IDs are 128-bit and unguessable; identical responses for "wrong password" and "no such room", whatever a socket sends first, and a guess at either costs the same against the per-address limit. Named rooms give this up by construction. |
| Number of connected peers | Relay fan-out | Not hideable in a client-server relay |
| Approximate document size | Ciphertext length | Padding to 256-byte buckets |
| Edit cadence and typing rhythm | Frame timing, the frame type in the clear header, and frame size | Edits are coalesced on an 80 ms timer. The optional Steady mode sends exactly one frame of typing activity (an edit or a cursor) every 400 ms while it is on: every edit not yet sent, merged into one update, otherwise the latest cursor position, otherwise cover, each padded to at least 512 bytes of plaintext so all three are the same length on the wire. Edits queued while the connection was down or while the tab waited for a key handover go out merged into the next tick's update. A tab waiting for a key handover sends nothing at all, so the stream stops for the length of the wait, and that gap shows. Frames that are not typing still go out when they happen: liveness pings, snapshots, sync requests, and shred, removal and key frames. That hides keystroke timing within a tick, how many keystrokes a small edit took, and when the cursor moves, from a network observer watching what the browser sends. Browsers slow timers in a tab that is not in front, so the tick rate drops when someone switches away, and that shows. It does not hide which ticks carried an edit. The server must read the frame type to store edits and not presence, so it learns when someone wrote, to the nearest 400 ms, and a network observer who also sees the replies can tell the same from the server's acknowledgement of each stored edit and from the 8-byte log index on the copy relayed to the others. Any update larger than about 508 bytes, such as a big paste or a backlog merged after a reconnect or a key handover, goes out larger, padded to 256-byte buckets, so its size shows. Session length shows either way. When someone leaves the room, typing not yet sent is dropped: up to 400 ms held for the next tick, plus anything still queued because the connection was down or a key had not arrived. Steady costs about 1.4 KB a second of upload |
| Session duration | Connection lifetime | None |
| Room TTL | The server enforces it, so it must know it | None. It is a scheduling parameter, not a secret |
| A named room's name | It is the routing address | None, by construction. This is the entire trade; it is why named rooms are a separate class with a separate promise |
| When a room's key changes, and how many times | It relays each rotation and enforces the room's current epoch | None. It already sees every departure that causes one |
| Who asked to remove whom, who agreed, and when a room's link changed | It checks the votes and replaces what it checks a JOIN against | None. Votes name connections, which carry no names |

## Known limits stated plainly

`Vec`/`String` growth reallocates and leaves stale copies behind; the allocator
may not return pages promptly; a root-level attacker on the host reads process
memory regardless; JavaScript strings are immutable and cannot be individually
zeroized, which is why client wipe ends in realm destruction via hard
navigation. `zeroize` narrows a window; it does not close a door.

The unlisted room key travels in the URL fragment. A fragment is never sent
to the server, but browsers write the full URL into their history, and a
browser with sync on copies that history to its vendor. So the client keeps
the key out of the address bar (`web/src/keyhandoff.ts`):

- A room opened from inside RÚNA (created on the front page, or joined by
  pasting its link into Join) gets the key handed over in memory. It is
  never in the address, so no history entry can carry it.
- A room opened from a clicked link has the fragment removed by
  `history.replaceState` as the page starts. The browser may already have
  recorded the address it was opened with, and no page can reach that entry.
  Measured in headless Chromium: after opening a room this way, no file in
  the profile held the key. Headless Chromium keeps no history database,
  though, so that run cannot speak for a desktop browser's history.
- After joining, an *everyday* room keeps the key in the tab's
  `history.state` so a refresh works. That is not the address, is not shown
  in or synced with history, and goes with the tab; a browser's session
  restore may keep it on disk until then. A *highest-security* room keeps it
  in memory only, and a refresh forgets it.

A shared room has no key in its address, but its address *is* its name, and
the name in someone's history says which room they were in. Opened from
inside RÚNA, a shared room sits at `/` with the name in memory, and takes
`/<name>` only once its sealed config says *everyday*; a *highest* one keeps
`/`, so a refresh leaves it. A name typed or clicked into the address bar is
taken out as soon as the room says *highest*, with the same caveat as a
clicked link. Its passphrase was never stored; a highest room's create form
also sets `autocomplete="off"`, which browsers may still override with an
offer to save, so the room tells people to decline it.

The level is chosen at creation and sealed in the room's encrypted config,
so the server cannot see it. A config that is missing or will not open is
treated as highest: a server that strips it cannot have a highest-security
room's key saved in the tab.

Someone who later reads a participant's history or sync account can open any
room whose clicked link was recorded there and is still alive. The README's
"If your safety depends on it" says to paste links into Join, and to make
rooms for people at risk with Highest security.

Delivery acknowledgements come from the server and are not authenticated. A
client stops resending an edit once the server says it stored it, so a hostile
server can confirm an edit and then throw it away. That is the same power as
dropping it, which a server holding the only copy of the log always had; the
acknowledgement is there to survive a dead connection, not a dishonest relay.

The expiry warning catches a server that contradicts itself, not one that lies
consistently. For a room with an absolute expiry, JOIN_ACK reports the time
remaining and `elapsed_secs`, the room's age by the server's clock. The client
adds the two and compares the sum with the duration sealed in the room's
encrypted config, and warns, and keeps the sealed value, if the server claims
less. A server that also inflates `elapsed_secs` makes the sum come out right
while ending the room early, and no warning appears. A server that omits
`elapsed_secs` skips that comparison, though the check that the kind of expiry
matches still runs. Neither gains the server anything, since it can delete a
room whenever it likes. What the check does is stop a server from shortening a
room by changing one number, and make a bug that does so visible.

The restart warning is server-authored and unauthenticated, like every other
server event. A hostile server can announce a restart that never comes, or stop
without announcing one. It could end a room at any moment regardless. The
warning exists so that an honest operator's redeploys stop costing people their
documents.

Restart tickets (PROTOCOL amendment I) let a room outlive a restart without the
server writing anything down. What makes that safe is what a ticket cannot do:

- **It cannot open a room.** It recreates one with the verifier it had, so
  joining still takes the key. A leaked ticket lets its holder recreate an
  empty room nobody can enter without the key, and only for ten minutes. A
  ticket is signed, not sealed, though: it carries the room's verifier, salt
  and Argon2id parameters, so for a shared room it also lets whoever holds it
  guess the passphrase offline, at Argon2id's cost per guess, where guessing
  online is held to a few tries a minute. A passphrase of the strength the
  page asks for still holds against that, and only members are handed
  tickets, which their pages keep in memory and send only to the server they
  came from, but a weak passphrase does not.
- **It cannot undo a shred, except across two restarts inside ten minutes,
  and then only as an empty room.** Tickets are issued when the process
  stops, only for rooms still alive at that moment, so a room shredded before
  then has none. One shredded after it was brought back is a tombstone in the
  new process, which refuses every ticket issued no later than the one the
  room was brought back from. A ticket from a later stop than that still
  brings it back, as the next point says, so a room brought back from an
  older stop's ticket and shredded returns if someone who was there at a
  later stop presents theirs, a member whose tab was away at the shred, say.
  A tombstone lives only in memory, though. If that process stops too before the first stop's tickets expire,
  ten minutes after it, the next process has never heard of the shred, and a
  ticket from the first stop brings the room back, empty, under its old link
  or passphrase. Nothing that was written comes back, since the server never
  held anything it could read, but the old link opens a room again. Closing
  this would take writing tombstones to disk, and the server writes nothing.
  A room brought back from a ticket that removes someone or changes its link
  within ten minutes also hands its members a ticket at that moment (next
  point), and that ticket can bring the room back the same way if the process
  stops or crashes within ten minutes of the change, under the new way in.
- **The newest ticket wins.** A process that brought a room back from one
  ticket replaces it when a ticket from a later stop arrives: the room takes
  the later ticket's way in, settings and epochs, and every connection that
  joined under the older one is closed and has to join again with what it
  holds. A ticket from the same stop or an earlier one changes nothing. A
  page presents a ticket it was handed before it joins again, so a member
  from the later stop replaces the room even when the older ticket's way in
  would still let them in. A person removed from a room (amendment K) may
  still hold a ticket from before the removal, from the restart that brought
  the room back. So when a removal or a link change lands in a room that has
  had a ticket in the last ten minutes, the server hands everyone who stayed a
  ticket for the room's new state at once, newer than any the room had
  before, crash or no crash (audit T1, December 2026). Before that fix, a
  crash after the removal left the removed person's ticket the newest one: it
  brought the room back under their old passphrase for the room's whole life,
  and members who missed the removal, who still hold only the old link, were
  let in and their pages sent the room their whole copy, which the removed
  person could read. What remains is the time between the removed person
  presenting their old ticket on the next process and the first member who
  stayed presenting theirs. A page presents its ticket on its next reconnect,
  and pages back off up to 15 seconds (plus jitter) while the server is down,
  so with a member who stayed online that is up to about 20 seconds after the
  server is back; measured on a local run it was 0.1 to 9.5 seconds for
  restarts of 0.5 to 10 seconds. A member who missed the removal and
  reconnects in that time joins the removed person's room, and their page
  sends it everything it has, which the removed person can read until the
  newer ticket replaces the room (in that run, 6 of 12 times). If no member
  who stayed reconnects within ten minutes of the change, the removed
  person's room stands under the old way in, and the others need a new room.
  If that room is still standing when the server stops a third time,
  the removed person is handed a ticket from that stop, newer than everyone
  else's, and theirs wins from then on; that takes three restarts inside ten
  minutes with nobody from the second stop presenting in between. Tickets are
  ordered by the server's clock in whole seconds, so two stops within the
  same second count as one; tickets one process issues for one room are
  always strictly ordered, by a count within the second. If the clock steps
  backwards between two stops (a time correction, or a virtual machine
  restored or moved), the earlier stop's tickets rank as the newer ones and
  win, and a ticket stamped up to 60 seconds in the future is still
  accepted, to allow for small clock differences. A clock that steps
  backwards within one process does not let a held ticket bring back a room
  shredded there: the process keeps the room's tombstone until its clock is
  past the expiry of every ticket the tombstone refuses.
- **A shared room's name is held for its members for a minute.** Someone who
  knows a shared room's name could create it on the new process before the
  members' pages, which back off while the server is down, presented their
  tickets; the restores then failed with the name taken and the room was
  gone for them (4 of 4 against a 20 ms poller in the second restart audit).
  A process with a restart key makes no named rooms for its first minute, so
  members whose pages are open and online get there first. A member whose
  room nobody brings back in that minute can still lose the name to someone
  watching for it. Nothing reaches the squatter: the page joins its room by
  id, and what someone types into the squatter's room is checked by the
  server and never reaches the squatter.
- **It cannot be minted without the key.** `RUNA_RESTART_KEY` is operator
  configuration, kept out of the world-readable env file. Someone who has it
  can recreate rooms of their choosing under chosen ids and names, but every
  field still passes the same validation as a new room, and the verifier still
  guards entry. They could squat a name, which anyone can already do while it
  is free.

Requests from pages on other sites are refused at `/api` and `/socket`, by
`Origin` (sent on every WebSocket handshake and POST) and `Sec-Fetch-Site`.
Nothing rides on cookies, so another site could never read anything; what it
could do was make its visitors' browsers send bad joins, spending those
visitors' own per-address guess budget until their real rooms were refused
with the same answer as a missing room. Clients that are not browsers send
neither header and pass, since they cannot act through someone else's browser.

Log indexes on relayed updates (amendment H) are written by the server outside
the AEAD. A server that lied about them could have a snapshot cover entries the
client never received, and those would be lost to later joiners. That is the
same power as dropping the entries, which the server holding the log always
had.
