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
- **A5:** Someone who has only the URL can guess only by asking the server, and
  those guesses are rate-limited and locked out. Guessing offline takes the
  room's salt and verifier, which the server and anyone holding a restart ticket
  have. For a shared room Argon2id at 64 MiB makes each of those guesses
  expensive, and the passphrase has to do the rest (see "Known limits stated
  plainly"). A private room's link holds 256 random bits, so there is nothing to
  guess.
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
  still forbidden, and Subresource Integrity on every script and stylesheet
  the HTML names. **Honest limit:** what the page's own script loads later,
  the two worker scripts (Monaco's and the preview's) and the chunks it
  imports on demand, comes from the same origin under the same CSP but
  without an integrity check: browsers offer none for a worker, and this
  build does not use import-map integrity for the chunks. A server that can
  change those files can change the HTML too, so this adds nothing to what
  the limit above already concedes.
- Trusted Types enforced, with the policy allow-list naming only `default` and
  the nine policies monaco-editor creates. **Honest limit:** the `default`
  policy's `createHTML` is a pass-through compatibility shim for Monaco's own
  DOM writes. It is not a sanitiser. The control that protects document
  content is `rehype-sanitize` in `web/src/render/pipeline.ts`, which runs
  inside the preview's worker, so only sanitised HTML reaches the page. What the
  `default` policy does enforce is `createScriptURL`, which is restricted to
  same-origin URLs.
- Reproducible builds of the web bundle. Its SHA-256 is served at `/version`, so
  anyone can build the same commit and compare.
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

A page wipes itself for a shred only once the server has answered it, so that
it never says a room is destroyed when the server was not told. A hostile
operator can use that to keep a page from wiping, by not answering, as they
could already by not passing on the votes. The page then stays as it was and
says that the room may still be there. And the answer only shows that the
server was told: nothing can show that it kept no copy.

The server's half of that is the purge cohort (PROTOCOL.md, amendment A). It
waits for an ack from every connection the latest shred request reached, and
it does not wait for someone who arrived after it, because they never saw the
vote. If any of those connections has gone, whether by a reload, a network
blip or someone leaving, or if anyone left in the 30 seconds before the
request or kept being turned away from the full room since, it waits for
everyone connected instead, so a member who reloads or drops cannot be left
out of a vote. It asks that again when the last ack arrives: when no request
says who the vote reached, everyone connected at that moment has to have
acked, so one member cannot ack from one tab while the others are out for a
moment and from a second tab once they are back. The price is that someone who
arrives between those acks keeps the room open. A purge that would complete
less than 30 seconds after someone left without acking waits until that is 30
seconds old, and then needs everyone connected, so a member cannot make the
server drop the others and ack before they are back. A member the server drops
counts as leaving until its connection has actually closed, which the server
does at once, so a slow link that takes a long time to close does not eat into
those 30 seconds. A restart puts everyone out at once, so for the first minute
after a ticket brings a room back the server treats everyone as having just
left: a shred agreed in that minute ends the server's copy when the minute is
over, and only if everyone connected by then has agreed. Otherwise the first
member back could end the room before the others had reconnected. Someone who
takes longer than that minute to come back is not waited for. During either
wait the server still has its encrypted copy, and opening the link then, even
only to check that the room is gone, can keep the room. A page that reloaded
less than 30 seconds before it shredded alone is in that position too. The
shred dialog and the page after it say this. The server
cannot read a request, so three edges remain. A member alone in the room when
it sends a request, with nobody having left in the 30 seconds before or kept
being turned away from the full room since, can purge the room alone for the
next three minutes, even if others join in that time; after three minutes the
request no longer counts. Someone who can keep the others out for longer than
30 seconds, by using up the connections their address or the whole server may
hold, can purge without them. Filling the room's own slots does not do it:
pushing someone out counts as someone leaving, and while they keep being
turned away because the room is full, the purge keeps waiting. Someone turned
away from a full room when nobody has left holds nothing back. And anyone with
the link can keep a room open that everyone else voted to shred, by sending a
request of their own during the vote, as a member present at the vote can by
approving and never acknowledging. The others' pages wipe and the server's
copy stays. That copy is readable only with the link the person already holds,
but it outlives the promise that the room is gone.

A tab that was offline while the others shredded the room comes back to a
refusal that does not say why: a room that was shredded, one that expired, one
whose link changed and one a restart has not brought back yet all look the
same to it. So that a restart does not cost anyone their text, it keeps what
it holds on screen for about a minute while it asks again, and only then lets
it go. There is one exception. A tab that lost its connection during a vote to
remove someone or change the link, a vote it had agreed to, keeps the text
read-only after that minute too, because the likeliest reason is that the vote
passed. If the others shredded the room instead, that copy stays until the
person closes the tab, or until the room's fixed deadline if it has one. A tab
that had itself agreed to a shred in that room lets the text go as before.

Those rules ask who is present, so they hold only if one member cannot push
another out of the room. From 0.2.0-rc.2 through 0.5.6 one could. The server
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
waits its share, and once it has waited ten seconds it waits only for frames
older than it, at most one from each other connection, and for half a second in
all for each connection that lets its turn go to waste. That is 77 seconds at
the very most on the shipped settings, and 2 to 34 seconds for a whole 1 MiB
frame in a simulation of floods from 31 connections, whether they came from one
address, from 31, from the member's own address, left and came back after every
frame, or stalled one after another. Typing and votes also have a small
allowance of their own on each connection, so someone who shares an address with
a flooder can still take part. The server keeps the bound under 100 seconds by
capping the room's size. While a
connection's frame waits for more than a second, the server tells its page so
every few seconds, and the page counts its acknowledgement and heartbeat
deadlines from the latest of those notices rather than giving the connection
up, for up to two minutes for each frame from when it becomes the oldest
waiting, so a member busy sending something large stays in the room and in
its votes. A page of 0.5.0 to 0.5.6 has those deadlines but does not understand the notices, so the
server turns it away until it is reloaded (PROTOCOL.md, 4016 and 4004): otherwise a
member flooding the room could make such a page give up during a link change
and change the link without it. The price falls at the upgrade to 0.6.0: a
room carried over by that restart comes back empty, because the pages that
would fill it again are the ones turned away, and that restart still runs
under 0.5.6's handover, so a room may not come back at all. Its document is
then only on the refused tabs' screens until someone copies it out
(DEPLOY.md, "Upgrading from 0.5.x to 0.6.0").
Presence frames are skipped for a member whose queue is busy rather than
getting them dropped, and presence and log replay may fill only half of a
queue, so the edits and removal frames behind them fit.

What is left is a member whose link is slower than what one room may send (1 MiB
a second by default). The server drops a member who cannot keep up with the
frames it must deliver, such as edits, rather than slow the whole room down to
that member, so a flooder sending edits at the room's budget can still push such
a member out, and so can an honest paste on a busy day. Once out, that member is
a newcomer to any vote that was running, and a link change or removal decided in
the meantime leaves them out. The purge does not: the server waits for a dropped
member to come back as described above. Changing that tradeoff would mean
letting one slow reader hold back everyone else's edits, and it is not made
here. Someone with many client addresses (many IPv6 ranges, or many Tor
circuits) still gets a share per address, so a member who keeps sending large
frames against them gets one share among that many, and each frame waits up to
the bound above. Websockets are shared out by network as well: one client may
hold a quarter of them by default, and the clients of one IPv6 /48, or everyone
coming over Tor, half between them. So one network cannot shut everyone out, but
someone who fills the Tor half with a few circuits does keep other Tor visitors
out while they hold it. The bound holds for a connection that keeps asking for
its turn. A member whose own link needs more than half a second for each frame
it is sent asks less often than that, and their large frames can wait longer
while the flood lasts.

Someone outside your room can't stop a removal in it by sharing your address.
Checking the votes behind a removal or a link change takes the server some work,
and what pays for it belongs to the connection that sends the change, not to its
address. So a stranger in the same office or behind the same carrier can't use
it up by sending bad ones in a room of their own. A change sent within seconds
of joining can wait up to eight seconds for its turn.

What strangers can still use up together is name lookups. One client gets 20 a
minute, one large network (an IPv6 /48, or everyone coming over Tor) 100 and the
whole server 200, so two large networks at once, or ten separate clients, can
keep a shared name from being found for as long as they keep asking. Private
rooms are opened by their link and need no such lookup, and people already in a
room stay in it.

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
- **A removal or link change does not excuse anyone from it.** A change of
  link starts the key again, which cuts out everyone who had already left.
  Someone who was handed the new link by that change and leaves straight
  after it, even before everyone else has finished applying it, still counts
  as a departure, and the key changes again a minute later.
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
that it is waiting for a member. Every member hands them over in turn, ten
seconds apart, until someone receives a frame the newcomer sealed under the
room's current key, so one member cannot keep a newcomer out by sending them a
handover that does not open: the newcomer shows that one as refused, and the
next member's lets them in. A newcomer whose tab sends nothing at all, in a big
room, is handed the secrets once by each member, which costs bandwidth and
nothing else.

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
applies the change only with an approval from everyone the request was put to
who is still connected, each of whom has answered since it was asked. Once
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
- **The new link opens the whole document once a member's tab has saved it
  under the new key**, which it does as soon as it has applied the change,
  usually within a second. If a large paste was cut off just as the change
  landed, so that part of it is in the room and the rest never comes, it takes
  about a minute, and nobody can make it take longer by sending pieces of it
  again. Until then the members' tabs ask to be kept open,
  and someone who opens the new link is told that earlier text has not reached
  them. If every tab that was there for the change closes before that, the
  earlier text is gone for good, because nobody else holds a key for it. A
  document too large for one frame (1 MiB unless the server is set otherwise)
  can't be saved this way, and the page says so. While the saving is due, the
  server takes it from any member and can't check it, so in those moments a
  member could save an empty document in its place. The member who has been
  connected longest can do that at any time.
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
  someone who was there. A tab that had agreed to the change and lost its
  connection before hearing that it went through is treated better: it keeps
  the text on screen, read-only, and says that either the link has changed or
  the room is gone.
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
  and it would not count if they gave it. Nothing they can read about the vote
  lets them test a guess at the new passphrase. They cannot change the room's key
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
- **Connections opened after a vote started are not asked, and the change
  closes them.** The server checks that everyone who was connected when the
  request passed through it, and is still connected, approved, so nobody can
  hold the vote down by opening connections once it has begun. When the change
  lands, the server closes every connection that wasn't asked, because one of
  them may be the removed person's, opened with the old link under another
  signing key. An early build of this release left them in the room. One of
  them could then block every later vote and shred, or put the members out for
  a moment and take the room with a link change of its own (audit SC-3 and
  SR-1, December 2026). Connections the person being removed holds
  under their own signing key are never asked. Connections they opened under
  other keys before anyone asked show in the room as extra people, have to be
  asked too, and can refuse, as described above. Several connections that share
  one signing key, other than the removed person's, are each asked separately.
  The server cannot read a request, so it counts a commit against its sender's
  latest one: a member who asked while alone in the room could, within 150
  seconds, change the link with their own approval alone, and everyone who
  arrived since would be left out. That is no more than a member can already do
  to a room by breaking its key.
- **A member who is still in the room can take it from the others.** They can
  send a key change that gives the new key to nobody. Every other tab then
  leaves for a moment to join again and be handed the key, which takes about a
  third of a second, and in that moment the member is alone and can change the
  link on their own approval. The others come back to a link that no longer
  works, and their pages keep the text on screen for about a minute while
  they look for the room, then let it go. The member learns nothing they
  couldn't already read. The vote rule doesn't stop this, because it only asks
  the people who are connected when a request is made. Someone who is in the
  room and wants to break it can always do that, by filling its history or by
  breaking its key, and removing them before they do is the only remedy.
- **The server cannot read a vote, so it cannot tell a refusal from an
  approval, or which request a vote answers.** It sees that a vote passed, and
  the approval itself is a signature the person who asked collects. If one
  member approves, another refuses and then leaves, the person who asked can
  still send the change within 150 seconds of asking. After that they have to
  ask again, and then everyone has to answer again (audit MP-3, December
  2026). The server can't tell what that answer was to, so a member who
  answers anything at all after the new request makes an approval they gave
  earlier usable again, as long as neither their connection nor the room's
  link has changed. The members' own pages refuse a change like that and say
  a key change was refused, because its votes don't cover everyone its request
  needed. They stop there and keep the text they have on screen, read-only,
  and the person who sent the change ends up alone under the new link.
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
- **Nobody can be removed in the first minute after a restart**, and the link
  cannot change then either, so that whoever happens to be back first cannot
  decide for the members still on their way. Ask again once the minute is
  over.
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
| That a room exists and when | Routing | Unlisted room IDs are 128-bit and unguessable; identical responses for "wrong password" and "no such room", whatever a socket sends first, and a guess at either costs the same against the per-address limit. The salt the server gives for a missing room is made up and looks like a real one, and stays the same across a restart as a real one does. Somebody who already holds the ID and asks more than once can still see the salt change when the room ends or its link changes, and then knows there was a room. Named rooms give this up by construction. |
| Number of connected peers | Relay fan-out | Not hideable in a client-server relay |
| Approximate document size | Ciphertext length | Padding to 256-byte buckets |
| Edit cadence and typing rhythm | Frame timing, the frame type in the clear header, and frame size | Edits are coalesced on an 80 ms timer. The optional Steady mode sends exactly one frame of typing activity (an edit or a cursor) every 400 ms while it is on: every edit not yet sent, merged into one update, otherwise the latest cursor position, otherwise cover, each padded to at least 512 bytes of plaintext so all three are the same length on the wire. Edits queued while the connection was down or while the tab waited for a key handover go out merged into the next tick's update. A tab waiting for a key handover sends nothing at all, so the stream stops for the length of the wait, and that gap shows. Frames that are not typing still go out when they happen: liveness pings, snapshots, sync requests, and shred, removal and key frames. With Steady on, the elected member's snapshot comes due after ten minutes, or once the entries this tab added to the room log pass a count, and an observer sees each of those entries go out; it is never triggered by how many keystrokes they took. That hides keystroke timing within a tick, how many keystrokes a small edit took, and when the cursor moves, from a network observer watching what the browser sends. Browsers slow timers in a tab that is not in front, so the tick rate drops when someone switches away, and that shows. It does not hide which ticks carried an edit. The server must read the frame type to store edits and not presence, so it learns when someone wrote, to the nearest 400 ms, and a network observer who also sees the replies can tell the same from the server's acknowledgement of each stored edit and from the 8-byte log index on the copy relayed to the others. Any update larger than about 508 bytes, such as a big paste or a backlog merged after a reconnect or a key handover, goes out larger, padded to 256-byte buckets, so its size shows. One too large for a single frame (over about 1 MiB with the server's default limits) goes out in parts, at most one part a tick; a tick where the send rate limit holds the next part back carries the cursor or cover instead, so no part leaves between ticks and no tick goes empty. Session length shows either way. When someone leaves the room, typing not yet sent is dropped: up to 400 ms held for the next tick, plus anything still queued because the connection was down or a key had not arrived. Steady costs about 1.4 KB a second of upload |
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

A hostile member can write a document that is expensive to draw. Parsing
markdown takes time that grows with the square of the input for some shapes
(long runs of emphasis markers, large tables, lazy block quotes, deep
lists), and up to 0.5.6 the preview drew the whole document on the page's
thread after every change, so 50 KB froze every member's tab for about 7
seconds and 100 KB for about 40, on every later edit and every join. A
frozen tab could not answer a vote either, including a vote to remove the
member who wrote it. The preview now draws in a Web Worker
(`web/src/render/worker.ts`) with a budget of 1.5 seconds; past that the
worker is stopped and replaced, the last good render stays on screen with a
note saying the document is too complex to preview, and the editor, the
dialogs and the votes keep working. The budget limits the work, not the
size of the answer: 40 KB of markdown that uses one long link address two
thousand times came to 100 MB of HTML inside it, for every member to hold
and lay out on every edit. So the worker sends back no HTML past 16 million
characters (a little over twice the most an honest document produced inside
the budget in my measurements: 7 million, from 1 MB of highlighted code),
and the preview keeps the last good render with a note saying the document
is too large to preview. What remains is that such a document cannot be
previewed or exported to PDF in its current form, and each change to it
costs a worker 1.5 seconds of CPU on every member's machine. The preview
asks for a render once edits pause for 150 ms, and at least once a second
while they don't; a render already under way finishes first, so on a
document close to the budget the preview moves about every 1.5 seconds. A
member who keeps typing can no longer hold everyone's preview behind for as
long as they type. The PDF is not printed from the preview, which can be
behind the editor: at the click the export takes the editor's text and has
the preview's worker draw it, under the same budget, size cap and
sanitiser, as a render tagged for the export alone
(`PreviewRenderer.snapshot`), and prints that render and nothing else. If
the text can't be drawn (too complex for the budget, too large, or the
worker failed), the export prints nothing and says why: otherwise a member
could freeze everyone's preview at a moment they choose and keep every
later edit, by anyone, out of every PDF without a word. Markdown export
writes the editor's text and is not affected. The worker holds a copy of
the text; it is stopped in the wipe and dies with the page.

A hostile member can send any bytes as an edit. Each page reads an update to its
end before any of it goes into the document (`web/src/doc/update-check.ts`). It
drops the update if it is damaged, holds anything but plain text of the one
document, or has a form I know the library stumbles over. After taking one in it
also lets go of waiting entries that claim a place the document has already
filled. Up to 0.6.0 the page let the library find out on the way, and ten bytes
could leave every tab in the room, and everyone who joined later, no longer
sending or showing edits without a word.

What is left is that members are trusted with the document. A member can write
and delete whatever they like in a room. They can write under the number the
library gave somebody else's tab, or delete ahead of time what that tab is about
to write. The tab takes a new number as soon as such an update reaches it, but
what its owner types in that moment can disappear for the others or for
everyone, and a member who keeps at it can keep doing that. With updates that
cross somebody's typing, a member can also keep what that tab writes afterwards
from the others without sending anything more. The page asks for the room's log
again when the copies differ, which brings the text back unless a snapshot from
another tab has replaced that log. A member can also
make tabs that got updates in a different order hold different text, and can
send updates that are slow to take in. The page compares its copy with the
others and warns when more than half of them agree on another text, so in a room
of three, one member who reports something false can keep that warning away.

A member can send updates that take very long to take in, because the library
compares an entry with everything between its neighbours. The page works
through those in short slices (`web/src/doc/intake.ts`), so it can still be used:
you can write, copy, export, remove the member or leave. But the order of updates
matters, so what others write shows only after the slow one is in, and that can
take minutes or longer. The page says so when it takes more than a few seconds.
Everyone who joins later works through it too. A single step is not cut up
further: one entry across a very large document, or one update of the full size
with hundreds of thousands of parts, can still hold the page for a moment.

An edit that builds on text the page doesn't have yet waits until that text
comes, since it may be somebody's. A member can leave a great many of those
waiting. They hardly slow down the edits that follow, but in the page's memory
they can take a hundred times their size, and they stay in the room's
snapshots. With ten megabytes of them, making a snapshot held the page for about
two seconds in my test.

Undo needs the text you deleted, so your tab keeps it. It is in that tab's
memory only (`web/src/doc/history.ts`), about 8 MB on top of the largest single
step, and it goes back into the shared document only when you press undo, as an
ordinary encrypted edit. It is overwritten when a step is dropped,
in the wipe, and when you leave the room, with the limits on wiping JavaScript
memory named above. I don't use the undo manager that comes with Yjs, because
it keeps deleted text inside the shared document, and every snapshot and every
person who joins later would get it from there. Undo only takes out characters
that your tab wrote. What you type and delete still reached the room when you
typed it: the encrypted edits stay in the server's log until a snapshot
replaces them, and someone with the key who joins before then receives them.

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
- A link written into the document cannot move the room's tab. Every link
  in the preview goes through one handler (`web/src/ui/follow-link.ts`): a
  fragment link does nothing and never reaches the address (the sanitiser
  allows no `id`, so a footnote's link points at nothing either), a path on
  this server opens in a new tab without an opener after a question that
  names the path, and another site opens in a new tab without an opener or
  a referrer after the question the page asks once. A Cmd- or Ctrl-click on
  a link in the editor goes through the same handler, with its address
  exactly as written. The pages the PDF
  export lays out on screen hold a second copy of the links, outside that
  handler, so they are inert: nothing in them can be clicked or focused.
  Behind that, a key in the address is taken when the page opens, or later
  only by a tab that holds no key for that room; a tab that holds one
  clears any later key from the address, ignores it, and puts an everyday
  room's saved key back on the new history entry. Up to 0.5.6 a fragment
  link in the document could replace the tab's key this way, and a path
  link could take the tab into another room.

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

A shared room's passphrase is what stands between someone holding the room's
salt and verifier (A2, A6) and its keys, since they can guess offline at
whatever rate they can afford. Someone being removed from the room does not
get to be one of those people: the vote shows them a commitment with random
bytes in it, and the new verifier goes out only with the change itself, to the
people who approved it. The new salt is public, like any shared room's. The page holds a new passphrase to an estimate
of 50 bits, when a room is made and when a removal or a passphrase change
chooses a new one, and every member's tab checks a new passphrase it receives
in a removal commit against the same estimate (`web/src/crypto/passphrase.ts`).
The estimate is a heuristic, not a measurement, and it errs low. It reads
full-width and other compatibility forms as the ordinary characters (Unicode
NFKC), for the estimate only, and keeps the lower of that score and the score
of the passphrase as typed, since NFKC also expands some single characters
into many; the key is derived from the passphrase exactly as typed. It reads
the digits of every script as the ASCII ones, for the estimate only too. It splits the passphrase into words at spaces and hyphens. A word
from the 2048-word list Generate draws from is worth 11 bits, so five
different ones, which is what Generate makes, score 55 and always pass. A word
repeated counts once. A word of letters in one case, or with only its first
letter a capital, is taken to be a dictionary word: nothing under three
letters, 8 bits at three letters, 10 from four to twelve. Longer than that, it
is taken to be words typed without spaces: Generate's words where it is made
of them, and otherwise 1.5 bits a letter, about what English text carries. A
run of letters from a script without capitals (Japanese, Chinese, Korean,
Arabic, Hebrew, Thai, Devanagari and others) is priced the same way by its
length, wherever it stands in the passphrase.
Anything else is described as the cheapest run of pieces it can find, each
priced by what it is: a random character from the classes the passphrase
uses, a known word (the Generate list, a short list of about 115 common
password words, number words) with its capitals and l33t spellings
(P@ssw0rd), where a word on the Generate list is always worth its 11 bits
even if it is also on another list, three or more number words in a row
(onetwothree) at about 5 bits each, a run up or down the alphabet or the digits (abc, 321), a walk
along a QWERTY keyboard (qwerty, 1qaz2wsx), two such walks woven together
(q1w2e3r4), digits and years, or a piece repeated end to end. A word that only
extends an earlier one (abc abcd abcde) is worth what its new characters add,
and a word that is the start of an earlier one is worth almost nothing. The
passphrase is then scored a second time with its words pulled apart: marks
and underscores become spaces, words written together in capitals (TheCatSat)
are split, and so are words of three letters or more from the digits next to
them (Butterfly2024). That second score adds 5 bits for the way of joining,
about one choice in thirty-two, plus a symbol's worth for every other mark,
and the lower of the two scores counts. It is used only when the pieces look
like a phrase: every piece a word or digits, with at least one word of three
letters or more, apart from one stray piece, which is priced as random
characters and may be a single character beside one word or up to three
beside two. Here a word is a common word of one or two letters, or three
letters or more in one case or with a capital first, with a vowel (a, e, i,
o, u or y) and, beyond eight letters, one vowel in five. Without a dictionary
that test cannot tell random letters from words, so a random password of
capitals, small letters, digits and symbols almost always keeps its first
score, but one of small letters and digits alone often comes apart into
"words" and digits and scores lower: measured over 4,000 each, 89.8% of
16-character and 95.7% of 20-character ones pass, against 99.8% and 100% for
the same lengths with capitals added.

What it still cannot see:

- It has no full dictionary. A well-known phrase of ordinary words ("the
  quick brown fox jumps over the lazy dog") is scored as if each word had been
  chosen freely, and a phrase typed without spaces passes from about 34
  letters whatever its words.
- A phrase whose pieces do not all look like words is scored as random
  characters: more than one stray piece, a stray piece longer than three
  characters, a name in mixed case (McDonald, iPhone), an abbreviation beside
  only one word (Chelsea_FC_2024), or digits between every word
  (the1cat2sat3on4the5mat).
- A l33t spelling of a word on neither list (L1v3rp00l) is scored as random
  characters, and so are letters from another script that only look like
  Latin ones (a Cyrillic a in Pаssw0rd), which NFKC does not fold.
- Digits that are well known (3141592653) are scored as random digits.
- Numbers written with punctuation are scored as random characters, although
  dates and phone numbers are easy to guess. Two dates (12/25/1990 01/02/2003)
  score 64 bits and one phone number (+1 (212) 555-0147) scores 51, so both
  pass.
- For scripts without capitals it knows no words, no names and no keyboard
  rows, only how long a run of letters is. Several everyday words in such a
  script, with spaces between them, pass from about five words of four letters
  each, as they do in English, and a well-known sentence written without
  spaces passes from about 34 characters. It also cannot tell that a
  character of Chinese or Japanese carries more than a letter does, so it
  refuses random ones that would be strong enough. Through 0.5.6 every such
  letter counted as a random symbol, and one everyday phrase of ten passed.
- A word on the Generate list is worth 11 bits wherever it stands, so that
  Generate's own phrases pass however they are joined. Eleven of its words
  are also common password words (password, google, winter, family and
  others), and a phrase of five of them, spaced or joined
  (PasswordGoogleWinterFamilyFriday), passes, though it is far easier to
  guess than its score says.
- Number words count as a cheap run only when three or more touch, so
  twelve, sixteen and nineteen, which are on the Generate list, keep 11 bits
  each when a single character or digit separates them
  (Twelve1Sixteen2Nineteen3 passes).

In the other direction, a random string of letters in one case needs at least
34 letters to pass, because up to twelve it is taken for one word and beyond
that for words typed together. It judges at most 64 words, 256 characters of
one word and 4,096 of the whole. A passphrase it passes can still be weaker
than it scores, and Generate is the way to get one that is as strong as it
scores.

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
less. A server that omits `elapsed_secs` gets the same warning, since its claim
can't be checked. For an idle room the window it reports is compared with the
sealed window, and one shorter is a contradiction. A server that also inflates
`elapsed_secs` makes the sum come out right while ending the room early, and on
a page's first join no warning appears. After that the page holds the server
to what it already knows: neither a later JOIN_ACK nor a TTL_EXTEND can move
the expiry earlier than the page's own reckoning of what is left, or shrink an
idle window, and one that tries changes nothing and shows the warning. The page
counts the time since with whichever of its two clocks has moved further,
because the monotonic one stops while some machines sleep, and it lets a figure
fall up to 30 seconds short for network delay without warning, though it never
moves the expiry earlier for it. A later JOIN_ACK that leaves out the sealed
config, or sends one that won't open, is checked against the config the page
already holds, which it keeps, and can't change the kind of expiry; it shows the
warning. On a page's first join the sealed config is all the page has to go on:
if the server leaves it out, the page takes the server's clear expiry as it
stands, with no warning, and if it sends one that won't open, the page warns
and sets no local deadline of its own. Through 0.5.6 TTL_EXTEND skipped every
one of these checks, so a single frame could end a room a second later on
every page, and a reconnect without the sealed config could do the same.
None of this gains the server anything, since it can delete a room whenever it
likes. What the checks do is stop a server from shortening a room by changing
one number, and make a bug that does so visible.

The page clears itself when an expiry runs out. For an absolute deadline it does
so by its own clock wherever it is, offline, removed from the room or left out
of a link change included. An idle room is different: only a tab that is in the
room can see whether anyone is active in it. So a tab that is offline keeps its
text, however long the room has been quiet, until it is back in the room or is
closed, and a tab that was removed or left out keeps it until it is closed. A
connected tab asks the server for an answer before it clears itself, so a server
that never answers can keep an idle room's text on that screen, as it can
already keep a shred from finishing. Activity is what the room has taken: while
a full room refuses someone's edits only they know that they are writing, so
another member's quiet tab can run out and clear itself meanwhile. Through 0.5.6
the idle clock ran everywhere without asking, and a laptop that had been asleep
or offline wiped text its owner had just written while the room was still open.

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
  page asks for still holds against that, and only people in the room are
  handed tickets, which their pages keep in memory and send only to the
  server they came from, but a weak passphrase does not. After a removal or a
  change of passphrase only the people who approved it get the ticket for the
  new one, then and when the server next stops. Someone who joined during that
  vote with the old passphrase is closed when the change lands and gets
  neither.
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
  If the shared name had been used for a new room by then, the new room still
  comes back under it: its ticket is the later one, and ends the old room.
  A room brought back from a ticket that removes someone or changes its link
  within ten minutes also hands its members a ticket at that moment (next
  point), and that ticket can bring the room back the same way if the process
  stops or crashes within ten minutes of the change, under the new way in.
- **The newest ticket wins.** A process that brought a room back from one ticket
  replaces it when a ticket from a later stop arrives: the room takes the later
  ticket's way in, settings and epochs, and every connection that joined under
  the older one is closed and has to join again with what it holds. A ticket
  from the same stop or an earlier one changes nothing. A page presents a ticket
  it was handed before it joins again, so a member from the later stop replaces
  the room even when the older ticket's way in would still let them in. A person
  removed from a room (amendment K) may still hold a ticket from before the
  removal, from the restart that brought the room back. So when a removal or a
  link change lands in a room that has had a ticket in the last ten minutes, the
  server hands everyone who approved it a ticket for the room's new state at
  once, newer than any the room had before, crash or no crash (audit T1,
  December 2026). Before that fix, a crash after the removal left the removed
  person's ticket the newest one: it brought the room back under their old
  passphrase for the room's whole life, and members who missed the removal, who
  still hold only the old link, were let in and their pages sent the room their
  whole copy, which the removed person could read. The removed person could also
  present their old ticket first, join alone and change the link on their own
  vote, which made the server hand them a ticket newer than everyone else's
  (audit MR-1, December 2026). A room brought back by a ticket now takes no
  removal and no link change for its first minute, so a member who stayed and is
  back within it still replaces the room. The cost is that nobody can remove
  anyone or change the link in the first minute after a restart. The page of
  anyone who tries says so, and asks nobody. It has the wait from the server and
  believes at most a minute of it, so a server that lies here delays a removal by
  no more than it can by dropping the request. What remains
  is the time between the removed person presenting their old ticket on the next
  process and the first member who stayed presenting theirs. A page presents its
  ticket on its next reconnect, and pages back off up to 15 seconds (plus
  jitter) while the server is down, so with a member who stayed online that is
  up to about 20 seconds after the server is back; measured on a local run it
  was 0.1 to 9.5 seconds for restarts of 0.5 to 10 seconds. A member who missed
  the removal and reconnects in that time joins the removed person's room, and
  their page sends it everything it has, which the removed person can read until
  the newer ticket replaces the room (in that run, 6 of 12 times). If no member
  who stayed is back within a minute of the removed person bringing the room
  back, the removed person, alone in it, can change its link, and from then on
  their room outranks everyone else's ticket. The others need a new room, as
  they do if nobody who stayed reconnects within ten minutes of the change and
  the removed person's room stands under the old way in. If that room is still
  standing when the server stops a third time, the removed person is handed a
  ticket from that stop, newer than everyone else's, and theirs wins from then
  on; that takes three restarts inside ten minutes with nobody from the second
  stop presenting in between. Tickets are ordered by the server's clock in whole
  seconds, so two stops within the same second count as one; tickets one process
  issues for one room are always strictly ordered, by a count within the second.
  If the clock steps backwards between two stops (a time correction, or a
  virtual machine restored or moved), the earlier stop's tickets rank as the
  newer ones and win, and a ticket stamped up to 60 seconds in the future is
  still accepted, to allow for small clock differences. A clock that steps
  backwards within one process does not let a held ticket bring back a room
  shredded there: the process keeps the room's tombstone until its clock is past
  the expiry of every ticket the tombstone refuses.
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

A page gives up an update split into parts when none of its parts has arrived
for two minutes of the page being awake and connected; time it spent offline,
frozen or asleep does not count. The first time, it counts nothing and asks the
server for the log again from the update's first part. Only an update that runs
out again after the server answered, or that the answer brought nothing more
of, has its entries counted as read, and never while the page is waiting for a
key. An ask counts as answered for an update only once a replay that began at
or below the update's first part has reached an entry the log already held at
or past its last part, since the server drops a sync request while another
replay is still running and a long replay can be partway through. An update
given up whose parts a snapshot covers is forgotten, so the page stops asking
for it. Only replayed document updates count:
a replayed snapshot looks exactly like one relayed live, so no snapshot answers
an ask, and one that covers an update's parts moves the page past them anyway.
So a part whose siblings never come holds back the snapshots after it for a few
minutes rather than for good. Through 0.5.6 such parts were never counted, and
one of them, from a tab closed halfway through a large paste, stopped the
room's history from being trimmed for the rest of its life. Counting them then
loses nothing the page could have had: it has just read what the log holds of
the update, and half an update can't be read. The page that sent it keeps it
until every part is stored, sending every part again on each reconnect and
after its parts stall for more than 100 seconds on either of its clocks. Once a
page has counted an update, a part at an entry it counted is ignored, and a part
at a new entry asks for the log at most once more in that update's life, from
that entry on. A page asks for the log again at most every 10 seconds and six
times in ten minutes of being awake, however many parts members send, so a
burst of parts costs each page at most that many replays.
A page holds at most four unfinished updates per connection and drops that
connection's own oldest first, so one connection's unfinished parts can't push
out another's update, which through 0.5.6 took 32 of them. A member who opens
many connections at once can still crowd the page's overall bound. A page puts
parts together per sender and message id, so a member can't slip a part of
their own into someone else's update or end it with a fake; through 0.5.6 the
id alone named it, and a member who had read the first part could do either.
What a member in the room can still do is keep one unfinished update open for
as long as they stay, by sending a part of it at least once every two minutes,
which holds snapshots back at that point while they do it. That is no more than
a member can do by writing until the room's history is full, and it ends when
they leave.
