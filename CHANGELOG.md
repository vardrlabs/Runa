# Changelog

Newest first. The release workflow reads the section matching the tag and
publishes it as the release notes, and refuses to build a tag that has no
section, so this file is not documentation of the release, it is part of it.

## 0.6.2

Reload tabs that were open during the upgrade: the fix is in the page.

### Security

- **A small edit from a member could freeze everyone's page.** The library that
  merges edits compares a new piece of text with everything between its two
  neighbours. A member with a changed client could make that millions of
  comparisons: 24 KB held the page for several seconds in my test, and twice as
  much takes four times as long. The same went for everyone who joined later.
  Other kinds held it with thousands of pieces that wait for something, or made
  every edit after them slow. RÚNA now works through such an edit in short
  slices, and the page can be used in the meantime. What others write shows only
  once it is done, and the page says so when that takes more than a few seconds.

### Changed

- **Joining a room no longer takes scrolling.** The front page was one narrow
  column with Join a room at the bottom, and choosing "Shared name" pushed it
  off the screen. On a window that is wider than it is tall, Join now sits on
  the left under the name and stays there, with the form for a new room beside
  it. On a phone or an upright window it comes first. The whole page fits a
  1280 by 640 window without scrolling, whichever kind of room you pick.
- **RÚNA is written in Vardr Runes now**, the lettering Vardr Labs uses for its
  project names, on the front page, on the notices and on the page a shredded
  room leaves behind. It is a drawing inside the page, so there is still no font
  to fetch from anywhere.
- **The background is a night sky.** Northern lights move slowly behind the
  page, and dust gathers into the runes for R, U, N and A, holds for a few
  seconds and lets go. It stays clear of the text, stops while the tab is
  hidden, and stands still if you have asked your system for less motion.
- The notices for a room that is gone, a link without its key and a passphrase
  to type look like the front page. The smallest text on the page after a shred
  is easier to read.
- The expiry and security menus are shorter, and what a choice means is written
  under them.

## 0.6.1

**Reload every open tab after this upgrade.** The security fixes are in the
page, so a tab that was opened on 0.6.0 goes on without them until it is
reloaded. Rooms carry over this time: people see the restart countdown and their
tabs join again by themselves. Wait until the room is back, then reload. In a
Highest-security room copy the link first, because the tab is the only place
that holds the room's key.

If a member had put odd content into a room before the upgrade, a reloaded tab
does not take in what a tab still on 0.6.0 sends of it, and the room can look
empty to it. If that happens, copy the text out of the old tab and paste it into
a new room.

### Security

- **One damaged update from a member could silently cut everyone in the room off
  from each other.** Every tab kept working as if nothing had happened, but
  nothing typed after that left it and nothing from anyone else showed, and no
  warning came up. The server keeps updates for people who join later, so the
  same happened to them. It took a member with a changed client and ten bytes,
  and it is in every release from 0.2.0-rc.2 to 0.6.0. The library that merges
  edits took such an update in halfway and then stopped reporting changes for
  good. Others like it could make the room look empty to newcomers, or keep it
  from being filled in again after a restart. RÚNA now reads the whole of every
  update before it touches the document, drops one that is damaged or has a form
  I know the library stumbles over, and doesn't let a forged entry stand in for
  text that is already there.
- **A room's document now takes in plain text and nothing else.** The same
  library can also carry objects, formatting and nested documents, which RÚNA
  never writes, and a member with a changed client could send them anyway. 0.6.0
  worked around several of these one by one, and some were left. With text that
  claimed to belong somewhere else, a member could still make your next edit
  land on the wrong characters: in my test, deleting "and " from "100 and not
  200" left "100 and n00". Such content is now dropped before it gets into the
  document.
- **A member could hide what you were about to type.** Your tab writes under a
  number, and a changed client could delete that number's next characters before
  you had typed them. Your text then showed on your screen and on nobody else's.
  Your tab now takes a new number as soon as such an update reaches it. What you
  type in that same moment can still be lost, and in some cases what you type
  after it stays hidden from the others too, until the page notices that the
  copies differ.

### Fixed

- **Undo takes back your own edits and leaves everyone else's alone.** The
  editor used to undo at the position where your text had been, and that
  position didn't move when somebody else wrote above it. If you had typed "ABC"
  after "hello world" and somebody put "12345" at the top, your undo deleted
  "wor" and left "ABC" where it was. This was the known limit in the 0.6.0
  notes. RÚNA now has an undo of its own that knows which characters you wrote,
  wherever they have moved to since. If somebody deleted part of what you typed,
  undo takes out the part that is left. If you deleted something, undo puts it
  back in the same place, around whatever was written there in the meantime.
- **Text you delete is no longer held by a second undo history inside the
  editor.** The new one is kept in your tab's memory and nowhere else, so undo
  adds nothing to the document's history that somebody who joins later could
  dig out. The text goes back into the document only when you press undo. The
  history is emptied when the room is shredded or runs out and when you leave
  it. It holds about 8 MB on top of your largest single edit, and past that the
  oldest steps go first. As before, reloading the page or opening a new tab
  starts without anything to undo.

## 0.6.0

**Upgrading from 0.5.x: copy your documents out before the upgrade, because
rooms that are open may not carry over this one time.** A room that is open
at a restart normally comes back on the new process empty, and the tabs of
the people in it fill it again from their own copies. At this upgrade that
can't happen. 0.6.0 turns away every tab that was opened on 0.5.0 to 0.5.6,
because such a page doesn't understand how the new server tells it its edit is
waiting its turn, and would give up on the connection and lose its place in
a vote. Those tabs hold the only copy of each open document, so a room that
carries over comes back empty. (A tab still open from 0.2.0 to 0.4.0, so from
before 8 October, is let in, because nothing in the way it joins tells the
server its age. It can't vote on a removal or be handed a new key, so reload
it too.) And the restart that installs 0.6.0 is still
run by the 0.5.6 server, which has the restart flaws this release fixes: a
tab that reconnects at the wrong moment loses its restart ticket and is told
the room is gone, which takes the text off its screen. So at this one
upgrade a room may not come back at all.

Before the upgrade, copy the whole document out of every tab you care about, and
the room's link with it: select everything in the editor and copy it, not only
what you typed recently. If a tab is still open afterwards, do the same as soon
as it shows its notice. A tab opened since 0.5.6 says "RÚNA was updated while
this tab was open, so this tab can no longer send your edits. Copy anything you
need from it, and the room's link, then reload this tab." The restart notice
above it still says to keep the tab open, because 0.5.6 doesn't take that one
down. Follow the reload notice. A tab from 0.5.0 to 0.5.5 says "This room is
full and your latest edits did not reach anyone. Copy your work out and start a
new room." instead; the room isn't full, but copying everything out is still the
right thing to do. Then reload the tab, and have one person paste the document
back into the room. Every paste is kept, so if several people paste it, it
appears several times. If the reloaded tab says the room is gone, make a new
room and paste it there. Do this before the room's idle time runs out: a tab
from 0.5.0 to 0.5.5 keeps counting the room's idle time while it is turned away,
and when the time is up it clears itself, and the last copy with it. In a
Highest-security room keep the link before you reload, because the tab is the
only place that holds the room's key.

If you run a server, deploy 0.6.0 at a quiet hour and tell the people who
use it beforehand to copy their documents out; `docs/DEPLOY.md` says the
same. 0.6.0 pages ask for the same reload notice and show it in the same
words, so later upgrades can use it, and a restart from 0.6.0 onwards runs
under the fixed handover.

### Added

- **Highest-security rooms change their key when someone leaves.** Once a person
  has been gone for a minute (ten minutes during a server restart, so everyone
  can reconnect), the person who has been in the room longest draws a new secret
  and hands it to each remaining member under a key agreed with that member
  alone. What is written afterwards is under a key the person who left never
  receives, so they can no longer read along quietly from ciphertext. That holds
  for someone who leaves straight after a change of link they were part of, too,
  even if they close the tab before everyone else has applied it. They can still
  come back with the link, visibly, like anyone else. A key change, or a change
  of link, still lands for everyone when the person who sent it closes their tab
  straight afterwards. Someone who joins later is handed the secrets by a member
  who is present and reads the whole history. The members hand them over in
  turn, ten seconds apart, until one of them sees that the newcomer can read the
  room, so one member can't keep a newcomer out by handing them something that
  doesn't open. Everyday rooms keep their promise that the link opens them
  later, so they do not rotate on a departure. The design and its limits are in
  `docs/THREAT_MODEL.md` and `docs/PROTOCOL.md` amendment J. A tab still running
  an earlier version can't be handed the new key. This server turns tabs from
  0.5.0 to 0.5.6 away in any case, as the note at the top of this release says;
  one from before 0.5.0 has to be reloaded to read what is written after a key
  change.
- **People can be removed from a room, and a room's link can be changed.**
  Everyone else in the room has to agree, and any one of them can refuse; the
  server checks that everyone agreed too. The person being removed isn't asked.
  They can't block it by changing the room's key, because while a request is
  open the server holds key changes back for up to two and a half minutes, and
  they can't block it by keeping a request of their own open, from one tab or
  several, because several requests can be open at once and all of theirs
  together take one place. Someone who has asked can close the dialog and still
  answer everyone else's requests while their own is open. Opening and closing
  tabs under their own key doesn't stop a request from starting either, even the
  tab the request names, because the room treats a person as their key. A member
  who is determined to stay can still block their own removal, though, with a
  second identity or a connection without one, and the threat model says how. A
  tab still running an earlier version can't vote, so nothing can be removed or
  changed while one is open until it's reloaded. The person who asks makes the
  new link first, or for a shared room types or generates a new passphrase, held
  to the same strength check as a new room's. An approval counts only for a
  person who has answered since the request it is used for, so one given to a
  request that failed can't simply be used again later. For the first minute
  after a restart nobody can be removed and the link can't change, so whoever is
  back first can't decide for the people still on their way. A change carries at
  most 32 approvals, so on a server set up for bigger rooms than the default of
  32 people, a room where more than that would have to agree can't do either
  until some of them have left. Once everyone has agreed, each member receives
  it sealed to them alone, the server stops accepting the old one, and the
  room's key starts again from the new one. The new link opens the whole
  document: one member's tab saves it under the new key as soon as the change
  lands, another takes over if that one can't, and someone who gets there first
  is told that earlier text hasn't reached them yet. The server also closes
  every connection that wasn't asked, such as one that joined while the vote was
  open, so the person being removed can't keep a second way in. The removed
  person's page says they were removed, and their old link or passphrase no
  longer opens the room. Their tab keeps what it already had on screen,
  read-only, so they can still read, copy or export it, but nothing written
  afterwards reaches it. Changing the link with nobody removed is what an
  everyday room can do about someone who once had the link, and a shared room
  changes its passphrase the same way. A member's tab applies a change only for
  a request it saw itself; a tab that was left out of a change says so, stops
  connecting, and keeps what it had, read-only. Anyone who was away at that
  moment comes back to the same "this room is gone" page as for an expired room,
  and needs the new link or passphrase from someone who was there. Someone who
  agreed to the change and lost their connection before it arrived keeps their
  text, read-only, and is told that the link has changed or the room is gone.
  The room's fingerprint changes, so it's worth comparing again. The limits,
  including what a dishonest server can still do, are in `docs/THREAT_MODEL.md`,
  and the design is in `docs/PROTOCOL.md` amendment K.

### Fixed

- **A large `RUNA_MAX_CONFIG_BLOB` no longer ends rooms at every restart.**
  The setting had no ceiling, and a room's restart ticket carries its
  encrypted settings, so above about 36 KiB a room could get a ticket no
  process would open and ended at each restart. The server now holds the
  setting to 32 KiB at most, which a ticket always fits. The default, 4 KiB,
  is unchanged. Every release with restart tickets, from 0.5.0, had this.

- **A room's state now changes in the same step as its members.** Two races
  in every release since 0.2.0-rc.2, both found in review, neither seen in
  use. A person whose link had been checked just before a room was destroyed
  could still be let in afterwards, into a room the server no longer listed:
  they never received the notice that it was gone, and could go on writing
  into it until they left. And someone leaving and someone joining at the
  same instant could leave a room marked as emptying with a member in it,
  and a restart then gave that room no ticket, so it ended. The server now
  refuses a join into a room being destroyed, as it refuses a wrong key, and
  marks a room emptying or busy again in the same step that changes who is
  in it, without ever overwriting the mark of a room being destroyed; a
  restart also hands over any room that still has members, whatever it is
  marked.

- **A local connection that said nothing no longer holds up Tor visitors.**
  The onion listener read each connection's PROXY line before it accepted the
  next one, so one connection from the box that sent nothing delayed every
  onion visitor behind it by two seconds. It now reads the line in each
  connection's own task. Only a process on the server itself could do this:
  the listener takes connections from loopback only. This shipped first in
  0.5.6.
- **The deploy never actually let unattended-upgrades patch Caddy.** 0.5.4
  through 0.5.6 checked where Caddy comes from with `apt-cache policy caddy |
  grep -q`, and the deploy runs under `pipefail`. `grep -q` stops at the first
  match, `apt-cache` then dies of SIGPIPE on its long output, and the check read
  as false, so `/etc/apt/apt.conf.d/52runa-caddy` was never written. The check
  now captures the output and matches it without a pipe. The same shape was
  removed from the running-config check and the Tor key check, where it had not
  caused a failure. `deploy-docker.sh` had it too, in its check of whether the
  site is in Caddy's running config, where a wrong answer restarts Caddy and
  drops every connection of every site on the box. That is fixed as well.
- **A reboot of the machine no longer ends every open room.** Restart tickets
  carry rooms over when the service restarts, but at a reboot systemd stopped
  Caddy and tor in the same instant as RÚNA. Every page lost its connection
  before the countdown had begun, the server saw nobody left to hand a ticket
  to, and the rooms were gone. The unit now has Caddy and tor wait until RÚNA
  has stopped. I found this by rebooting my own server with a room open, and
  with the fix the same room was back as soon as the machine was. If your proxy
  is another one, add its name to the `After=` line in `deploy/runa.service`.
  With Docker nothing orders the two, so stop the container yourself before you
  reboot. This was in every release with restart tickets, from 0.5.0.
- **A deploy with the onion service on no longer cuts onion visitors off just
  before the restart.** `deploy-oracle.sh` restarted tor every time, seconds
  before it restarted RÚNA. That closed every onion visitor's connection, so
  the server saw nobody connected, stopped without its countdown and handed out
  no tickets, and a room with only onion visitors in it was gone afterwards.
  The deploy now leaves tor alone when its configuration hasn't changed, and
  reloads it, which keeps circuits, when it has. An upgrade of the tor package
  still restarts it, and after one the deploy waits a few minutes at most for
  the onion service to answer again before it goes on.
- **A tab that outlives a deploy can still load the rest of itself.** The page
  loads some of its files only when they're needed, such as the PDF export,
  and a deploy deleted the old version's files up to 75 seconds before the
  restart. A page opened in that time was blank, and a tab that came through
  the restart could never load what it hadn't loaded yet. The deploy now swaps
  the files right before the restart and goes on serving the previous version's
  beside the new ones until the deploy after.
- **A deploy can be undone.** `deploy-oracle.sh rollback` puts the previous
  binary, bundle and unit back and restarts. The deploy keeps that copy before
  it changes anything, and replaces it only once the version after it has
  answered, so a failed deploy never costs the last version that worked.
- **The deploy says so when it went wrong.** A server that answered with
  another commit or bundle was only a warning, and the script still said
  DEPLOYED. It now fails. Its check for client addresses in Caddy's log warned
  on every clean box and passed when it couldn't read the log; both are fixed.
- **A tab that gets back before its room does keeps its text.** After a restart
  a room comes back when someone who was handed a ticket presents it. A tab
  without one, because its connection was down at that moment, could reach the
  new server first. It was told there was no such room and dropped its text,
  seconds before someone else brought the room back. Now a tab that was in the
  room keeps its text, says what it is waiting for, and tries again every 15
  seconds for a minute before it gives up. What you type meanwhile is sent if
  the room returns. It can't tell a restart from a room that was shredded while
  it was away, so in that case too the text stays on your screen for up to a
  minute longer. This was in every release with restart tickets, from 0.5.0.
- **A new shared room no longer loses its name to an old ticket.** If a shared
  room was shredded, its name used for a new room, and the server then stopped
  twice within ten minutes, a ticket for the old room could bring it back,
  empty, and with the name. Everyone from the new room was then told that their
  room was gone. When two tickets name the same shared room name, the newer one
  has it now, and the older room ends. This was in every release with restart
  tickets, from 0.5.0.
- **A room shredded while the restart tickets go out leaves nobody a ticket.**
  The stopping server made a room's ticket and then handed it out, and a shred
  that finished in between still left members holding a ticket that would have
  brought the room back, empty, under its old link. The server now looks at the
  room again just before it hands its tickets out, and a member whose ticket is
  still waiting to be written is told about the shred instead. What's left is a
  member whose ticket was written a moment before the shred finished. This was
  in every release with restart tickets, from 0.5.0.
- **A PDF that couldn't be laid out completely isn't printed any more.** When
  the layout failed part of the way through, the export printed whatever it had,
  which could be the first few pages or a blank one, and said nothing. Now it
  prints nothing and says why. If the layout code failed to download, the next
  export tries again; until now every export after that failed too, until you
  reloaded. Every release through 0.5.6 had this.
- **The page says that it copied a link, or asked for something, only when it
  did.** It said a link was copied without checking whether the browser had
  allowed it, which matters most for a link that is shown once. On a tab that
  wasn't connected Extend did nothing at all, and Resync said it had asked the
  room for a full copy. All of this is in 0.5.6. The page now says that nothing
  was copied, or that it isn't connected.
- **A tab that has to be reloaded says only that.** When the server turns a tab
  away because it is older than the server, the tab now takes down the restart
  notice that says to keep it open, and hides the buttons that can't work any
  more. Copy link and Export stay, because they are what the notice asks for.
- **A setting the server can't read is no longer ignored in silence.**
  `RUNA_MAX_CONNECTIONS=168 # was 256` in `runa.env` reaches the server with
  the comment in it, because that is how systemd reads the file. The server
  dropped the value and ran with its default of 1024 connections, and nothing
  said so. It now logs an error that names the setting. The deploy's own check
  of that file reads it the way the server does, and a test holds the two to
  the same figure.
- **A room without an expiry no longer ends because nobody typed.** A room set
  to "No expiry" is meant to last until it is shredded, or until it has been
  left empty and unedited for twelve hours. The server counted from the last
  edit alone, so a room that people had open all day without typing ended within
  a second of the last tab closing, or of one connection dropping. It now lasts
  twelve hours after the last person leaves, or after the last edit if that is
  later. This was in every release since 0.2.0-rc.2.
- **A first deploy with `deploy-docker.sh` works.** It added the example host
  name from the template to the Caddyfile instead of the one it was given, so
  the site never answered, and every run after that added the same block again.
  It now writes your host name, once. If you ran it before, look in
  `/etc/caddy/Caddyfile` for blocks that start with `runa.example.com` and
  delete them. This was in every release since 0.2.0-rc.2.
- **An edit the server had no room for no longer cuts a tab off from everyone
  else.** When a room's history or the whole server's was full, the server
  refused an edit and the page dropped it. Everything that tab wrote later
  builds on the dropped edit, so the server stored it and nobody else could read
  it, for as long as the tab was open, and the page could stop saying so. One
  large paste was enough, or one keystroke at a moment when somebody had filled
  the space all rooms share. The page now keeps what you write after a refusal
  and sends all of it in one piece once there is room. It tries after ten
  seconds and then at growing gaps, and says so until everything has gone out.
  An edit too large for one message is tried less often, at most an hour apart,
  because every try that is refused takes space from the others. By reading the
  code, 0.5.6 and earlier have this.
- **A tab no longer clears itself while the room is alive.** The server ends an
  idle room only once nobody is in it, but each page also ran a clock of its own
  from the last edit it had seen. A tab that was offline when that clock ran out
  wiped what you had just written, and said that the room was destroyed, while
  the others were still working in it. An offline tab now keeps its text until
  it is back in the room or you close it, and a connected one asks the server
  before it clears itself. Someone joining counts as activity on every tab. A
  room with a fixed end still ends then, everywhere. The price is that an
  offline tab leaves an idle room's text on its screen, and the threat model
  says so. By reading the code, 0.5.6 and earlier have this.
- **The editor can be typed in again when a countdown is called off.** In an
  idle room's last seconds the editor turns read-only. If somebody else then
  typed, the countdown went away and the editor stayed locked.
- **A slow reply no longer finishes over a newer one.** When a connection
  dropped right after joining, the page could say SECURE while it was offline,
  and with two joins close together the older one could finish last and put its
  settings back.
- **The page says why when a room is full or the server doesn't answer.** A full
  room left a newcomer on "Connecting" with no reason, and a passphrase that was
  never tried, because the server hadn't answered, was called wrong.
- **A PDF fits wide tables and long links on the page, and says when it can't
  fit everything.** The last columns of a wide table, the end of a long link and
  most of a table row taller than a page were left out of the PDF, and nothing
  said so. If something still doesn't fit, the page now asks before it prints
  and points at Markdown export, which has all of it.
- **Export and the votes work from the keyboard, and your next space no longer
  answers them.** Opening Export left the keyboard in the editor, so it couldn't
  be used without a mouse. A request to shred, to remove someone or to change
  the link put the focus on one of its buttons, so whoever was typing answered
  it by accident. Now each dialog takes the focus itself, keeps Tab inside, and
  gives the focus back.
- **The shred dialog says when the server can take up to a minute.** If somebody
  left in the last 30 seconds, a reload of your own tab included, or the server
  has just restarted, it waits before it destroys its encrypted copy. Opening
  the link again in that time can keep the room, and the page now says so.
- **A deploy from a Mac no longer installs stray files.** macOS puts small
  attributes on files, its `tar` packed them with the page, and Linux unpacked
  each one as a `._` file next to the real one. A deploy of this version put 105
  of them on the box, where they were served and copied along by the next
  deploy. They held nothing private. The deploy now packs the page without them
  and removes any that an earlier deploy left. 0.5.6 had this too.
- **A join could in principle lock up the server.** The server built its reply
  to a join while holding the room log's read lock and asking for it twice
  more in the same statement. Rust's standard lock makes a new reader wait
  behind a writer that is already waiting, and that writer waits for the first
  read, so a join and an edit arriving at exactly the wrong moment would wait
  on each other forever, and every later edit to that room would stall another
  server thread. I could not make it happen: about 460,000 joins against a
  steady stream of edits never hit it. The reply now reads the log once.
- **A room destroyed just after a restart could in principle come back
  empty.** After a restart every member presents a ticket for the same room,
  and the server checked whether the room had been destroyed before it took
  the lock that puts the room back. If the room was brought back by one member,
  shredded and removed in that gap, another member's ticket then brought it
  back, empty, under its old link. The removal also took the room out before
  it wrote down that it was destroyed, a second gap of the same kind. Both
  gaps were microseconds wide, and a shred takes a vote and its
  acknowledgements, so I only made it happen in a test that removes the room
  the instant it is back. The server now records the destruction before the
  room leaves and checks for it again under that lock. This was in every
  release with restart tickets, from 0.5.0.

### Known limit

- **Undo can take out someone else's text.** If somebody writes above the place
  you last typed and you then press undo, the editor undoes at the old position,
  so it can delete some of their text and leave some of yours. As far as I can
  tell from the code it has always been like this. The usual way to fix it keeps
  deleted text in the document's history, where people who join later could dig
  it out, so I want to think that through before I change it.

### Security

- **One connection could make the server hold memory without limit.** The
  websocket layer answers every ping, and when a client didn't read the answers
  it kept them, with no ceiling. Pings counted against none of a connection's
  limits either, so a client that joined a room, one of its own would do, and
  then pinged without reading made the server hold about a byte for every byte
  it sent. Past the memory cap the kernel stops the service, and every open
  document goes with it. I reproduced it on 0.5.6: 192 MiB of pings from one
  connection took under three seconds and left 225 MiB held. By reading the
  code, every release since 0.2.0-rc.2 has it. Now what a connection has waiting
  to be written is capped at a little over one frame, and pings and pongs count
  against its frame and byte limits like any other message. Nothing in a room
  was exposed. If you run 0.5.6 or earlier, this is the entry to update for.
- **A room's history kept its memory after a snapshot emptied it.** The table
  behind a room's history grew with it and never shrank. A room filled with tiny
  entries and then compacted by a snapshot went on holding 56 MiB that nothing
  counted, and since the history budget had been given back, the next room could
  do the same. The table now shrinks with the history. I found this by reading
  the code, it is in every release from 0.2.0-rc.2 through 0.5.6, and a test now
  measures it.
- **The first member back after a restart could shred the room for everyone.** A
  restart closes everyone's connection at once, and their pages come back over
  the next seconds. The new server had no record that anyone had just left, so
  whoever was back first looked like the whole room, and one acknowledgement
  from them ended it for the others. This was in every release with restart
  tickets, from 0.5.0; I checked it in 0.5.6 by reading the code. For its first
  minute a room brought back by a ticket now treats its members as still on
  their way. A shred that everyone agrees to in that minute finishes when the
  minute is over, and only if everyone connected by then has agreed.
- **A tab no longer says a room is destroyed when the server was never told.**
  If you were alone in a room and pressed Shred while your connection was down,
  the tab wiped itself and showed the page that says the room, its keys and its
  history are gone. Nothing had left the tab, and the room stayed open to anyone
  with the link. The same happened if yours was the last approval a vote needed,
  and on a connection that had died without the browser noticing, as after a
  laptop wakes. This was in every release from 0.2.0-rc.2 through 0.5.6. Now a
  tab wipes itself only once the server has answered that it read the tab's
  acknowledgement. Without a connection a shred isn't started and an approval
  isn't counted, and if no answer comes nothing is wiped, and the dialog says
  that the room may still be there. A vote that ran out no longer says that
  nobody answered when somebody had.
- **One network could take every connection the server has.** One client may
  hold a quarter of the server's websockets, or 64 if that is less, and an IPv6
  client is counted by its /64. So a single host with a routed /48, which is
  free to get, or somebody with a handful of Tor circuits, could take all of
  them, and then nobody else could join a room. This is in 0.5.6 too. The
  clients of one /48 or /56 can now hold half of the websockets between them,
  and so can everyone coming over Tor. The other side of that is that somebody
  who fills the Tor half keeps other Tor visitors out, though no longer everyone
  else.
- **The client's address is read from the proxy's own X-Forwarded-For line.**
  Behind a trusted proxy the server limits each client by the last address in
  that header, which is the one the proxy added. It looked only at the first
  header line, though, so behind a proxy that adds its own line after the
  client's, the client chose the address its limits were counted under. This was
  in every release from 0.2.0-rc.2 through 0.5.6. The Caddy and nginx setups in
  the README send a single line and were not affected. The server now reads the
  last line. A byte in that line that isn't plain ASCII also made the server
  count the client as the proxy itself, and it no longer does.
- **One host could stop everyone from opening shared rooms by name.** The server
  answers at most 200 name lookups a minute, and an address gets 20 of them. An
  IPv6 client is counted by its /64 and a Tor visitor by their circuit, so one
  host with a /48, or somebody with ten circuits, could use up all 200, and
  everyone else was told their passphrase was wrong. People already in a room
  were not affected. The clients of one /48 or /56 can now use at most half of
  the lookups between them, and so can everyone coming over Tor. Ten separate
  IPv4 addresses can still use them all up. This was in every release since
  0.2.0-rc.2.
- **A restart told someone holding a room id whether the room was still live.**
  If a room doesn't exist, the server answers a question about it with a made-up
  salt, so that a missing room looks like a real one. It drew the key for those
  salts afresh at every start, while a room that came back after a restart kept
  its real salt. So somebody with a room id and no key could ask before a
  restart and after it, and a salt that stayed the same meant a live room. The
  made-up salts now survive a restart too. It never revealed anything written in
  a room. This was in every release with restart tickets, from 0.5.0. A salt
  still changes when a room ends or its link changes, and the threat model says
  so.
- **A server could move a tab past edits it had never sent.** A tab counts what
  it holds of the room's history, and an acknowledgement from the server moved
  that count even when it answered nothing the tab had sent. So a server could
  have a tab skip entries without missing them, and the next snapshot from that
  tab would have left them out for people who join later. A server that holds
  the history could always drop entries from it, so this gave it little that was
  new. From 0.5.0 through 0.5.6. Only an acknowledgement for something the tab
  sent counts now.
- **One member with extra connections could knock other members off a room.**
  The server drops a member whose outgoing queue is full, because a member who
  misses an edit or a removal would silently fall out of step. Each connection
  had its own sending limit, though, and a room takes 32 of them, so from
  0.2.0-rc.2 through 0.5.6 one person with extra tabs or scripted connections
  could send many bursts into a room at once, fill a slower member's queue and
  get them dropped. With that member out, everyone the server counted as present
  was the flooder: their connections could approve a shred nobody had asked for,
  keep the room full while the member tried to get back in, or, with the removal
  feature added above, change the link on their own votes alone. A room now has
  one sending budget shared by all of its connections, the same 1 MiB a second
  as a single connection by default (`RUNA_ROOM_BYTE_RATE`), with a burst of at
  most half a member's queue. A frame the room can't take yet waits on its
  sender's connection, so nobody is closed for it, and waiting frames take
  turns, shared evenly between client addresses and then between one address's
  connections, so 31 connections from one address get one address's share. A
  typed edit, a vote or a join from someone who has sent little lately goes
  next, a few milliseconds even behind whole-frame floods, and each connection
  has a small allowance of its own, so someone who shares an address with a
  flooder can still type and vote. A large paste or snapshot waits its turn, and
  once it has waited ten seconds it goes by age, so no flood can hold it for as
  long as the flood goes on: in a simulation of floods from 31 connections a
  whole 1 MiB frame waited 2 to 34 seconds, and on the shipped settings the
  longest it can wait is 77 seconds. That is for a connection that keeps asking
  for its turn, which one on a very slow link doesn't always do. The server
  makes a room smaller rather than let that bound pass 100 seconds, because a
  page allows two minutes. While a frame waits, the server tells the page so
  every few seconds, and the page doesn't give the connection up for dead
  meanwhile (for up to two minutes). Joining pays for the notices every member
  gets about the join and the leave, so connecting and disconnecting over and
  over can't flood anyone either. What a page kept sending while its frame
  waited, or while its own link stalled, isn't taken for a burst once the wait
  ends, and each part of a long paste gets its own two minutes from when the
  part before it is stored. Presence frames are now skipped for a member whose
  queue is busy instead of getting them dropped: the page sends presence again
  every ten seconds. Presence and log replay may only fill half of a member's
  queue, so the edits, snapshots and removal frames behind them fit. A member
  whose link is slower than what the room may send can still fall behind and be
  dropped by a steady stream of edits, as before; the server drops a reader that
  can't keep up rather than slow the whole room down. Nobody's key or text was
  exposed.
- **One member could purge a room with no shred request at all, by having the
  others dropped first.** When no shred request is on record, the server waits
  for everyone connected to acknowledge a purge. A peer whose queue fills up is
  dropped from the room, and one connection may send 2 MiB at once, so a member
  with several tabs could flood the others off a slow link and acknowledge from
  all of its own tabs in the quarter of a second before their pages reconnected.
  The room was purged with them in it, and their pages came back to "this room
  is gone". I reproduced it over real sockets against the current code. By
  reading the code, every release since 0.2.0-rc.2 has it, though I have not run
  it against a release build. Now, if someone left without acknowledging less
  than 30 seconds before a purge would complete, the purge waits until that is
  30 seconds old and then needs everyone connected at that point, including the
  person who left, once back. And when no request says who was asked, everyone
  connected when the last acknowledgement arrives has to have sent one, so one
  member can't acknowledge from one tab while the others are out and from a
  second tab once they're back. The price is that someone who joins between
  those two acknowledgements keeps the room open. Someone the server drops
  counts as leaving until their connection has actually closed, and the server
  now closes it at once instead of first sending everything that was queued for
  it, which on a slow link took longer than the 30 seconds. A page reconnects
  within 20 seconds of seeing its connection close, so it is back in time. An
  honest purge with nobody leaving completes at once as before, and members
  closing their pages right after they acknowledge do not hold it back. The
  room's shared sending budget in the entry above now stops the flood itself,
  and this wait covers a member who drops out for any other reason, such as a
  bad link. Filling the room so the person who left is turned away does not keep
  them out of the count: while they keep being turned away because the room is
  full, the purge keeps waiting. Someone turned away from a full room when
  nobody has left in the 30 seconds before does not hold back an honest purge.
  Someone who can keep a member out for longer than 30 seconds in another way,
  by using up the connections one address or the whole server may hold, can
  still purge without them.
- **One member could purge a room alone once the others had reconnected.**
  Since 0.5.0 the server has decided who must agree to a purge from the
  latest shred request it passed on: everyone who was in the room then. It
  told them apart by when they joined, and it cannot read the request, so
  anything sent as one counted. A member who sent one could, for the next
  hour, purge the room on its own acknowledgement once everyone else present
  had reloaded, reconnected after a network blip, or joined after it. The
  creator of a new room could send one while alone, share the link, and
  destroy the room with everyone's work in it later. I reproduced both on a
  live server, and a third: a member could make the server drop someone with
  a slow connection by flooding the room from extra tabs, and send its request
  in the moment before they reconnected. This entry closes the request side
  of that; the entry above covers a purge with no request at all, and the
  first entry in this list the flood itself. The server now records the
  connections a request reached. If all of them are still there, they are the
  ones who must agree. If any has gone, by a reload, a blip or leaving, or if
  anyone left in the 30 seconds before the request, everyone connected must
  agree. A request now counts for three minutes instead of an hour. Two edges
  remain, and both have been there since 0.5.0. Within those three minutes, a
  member who was alone at its own request, with nobody having left in the 30
  seconds before or kept being turned away from the full room since, can
  still purge alone, because someone who arrives during a
  vote never sees it. And someone with the link can still keep a room open
  that the others voted to shred, by sending a request of their own during
  the vote; the others' pages wipe and the server's copy stays.
- **One member could pass off another member's old shred approval as a new
  one.** A shred vote signs the id of the request it answers, and the person
  asking chooses that id. From 0.2.0-rc.2 through 0.5.6 nothing refused a
  request that reused an old id, and nothing checked that a vote came from the
  connection of the person who signed it. So a member who had seen someone
  approve one request could later, with the same people in the room, send a new
  request under the same id and pass that approval along from their own
  connection. Every tab counted it, the tab of the person whose approval it was
  included, and that person never clicked anything. In a room of three, one
  approval taken from a request someone else had refused was enough to wipe
  every tab. Each tab now takes a request only from the connection of the
  person it names as asking, and a vote only from the connection of the person
  it names as voting, both only for its own room, and a vote has to carry the
  epoch of its request. A tab also remembers the last 256 request ids it has
  made or taken and refuses one that comes back. Nobody's key or text was
  exposed.
- **A shred vote that had run out of time could come back.** Each tab checks
  who is still present every ten seconds, and from 0.2.0-rc.2 through 0.5.6
  that check put an expired vote back to waiting, with no deadline left. If
  everyone but one person had approved, that person could send the last
  approval at any later time, and every tab would wipe. Until the page was
  reloaded, the revived vote also made the tab refuse every new shred request
  as busy. A vote that has expired, been refused or been approved now stays
  that way, a request that a tab refuses leaves its last vote as it was, and an
  answer clicked after the deadline casts nothing.
- **An approval for one shred request could be counted in the next one.** A
  tab checks an incoming vote against the request it has open, then checks the
  vote's signature, and only then counts it. From 0.2.0-rc.2 through 0.5.6 it
  counted the vote in whatever request was open once the signature check
  finished. If the person asking cancelled and asked again while that check
  was running, an approval someone gave the first request was counted in the
  second, which they never saw. A tab's own answer had the same gap while it
  was being signed. The window is the time one signature check takes, well
  under a millisecond, and I could only make it happen by holding the check
  open in a test. Each tab still needs everyone's approval before it wipes its
  own copy, and the server still waits for every member before it drops the
  room. A vote now counts only if the request it was checked against is still
  the open one and still open, and an answer signed for a request that has
  since closed is neither counted nor sent.
- **Shred asks everyone in the room, and nobody can choose a lower bar.** From
  0.2.0-rc.2 through 0.5.6 the person asking could choose MAJORITY (more than
  half) or THRESHOLD (two-thirds) instead, and both counted each connection as
  one voter. Someone who opened more tabs than the rest of the room together,
  under their own key or a fresh one on each, could pass a shred they had asked
  for themselves before anyone else had time to answer. I took both out. A
  shred now needs every person connected when it is asked for, and each open
  tab counts as one of them, so an extra tab can refuse but can never outvote
  anyone. Tabs on this version refuse a MAJORITY or THRESHOLD request from an
  older one and say why, and the dialog no longer offers a choice.
- **A shred vote stays open for at most two minutes.** A tab used to accept a
  request asking to stay open for up to an hour. It now refuses one that asks
  for more than two minutes and never asks for more itself; the page asks for
  one minute.
- **Steady mode didn't hide typing rhythm, though the threat model said it
  closed that channel.** From 0.2.0 through 0.5.6, turning Steady on only
  added a padded cover frame every 400 ms. Edits still went out on the 80 ms
  timer as you typed, and every cursor move sent a presence frame of its own,
  128 bytes on the wire against the cover's 316, so anyone watching the
  connection could read keystroke timing between the cover frames, and the
  server could read it from the frame type. The mode cost bandwidth and hid
  nothing. Now, while Steady is on, exactly one frame of typing activity
  leaves every 400 ms: every edit not yet sent, merged into one update, or
  else the latest cursor position, or else cover. All three are padded to 512
  bytes, so they're the same length on the wire. Edits that waited out a
  reconnect or a key handover go out merged into the next tick's update. A tab
  waiting for a key handover sends nothing at all, so that gap shows. Frames
  that aren't typing still go out when they happen: liveness pings, snapshots,
  sync requests, and shred, removal and key frames. That hides keystroke
  timing within each 400 ms and when you move the cursor. Browsers slow timers
  in a tab you've switched away from, so the tick rate shows when you do. It
  can't hide which ticks carried an edit: the server has to read the frame
  type to know what to store, so it learns when someone wrote, to the nearest
  400 ms, and someone watching the connection both ways can tell the same from
  the server's acknowledgements. Any update larger than about 508 bytes, a big
  paste or a merged backlog, still goes out larger, so its size shows. One
  over about 1 MiB goes out in parts, one part at a tick, and a tick where the
  send rate limit holds the next part back carries the cursor or cover. Before
  I fixed that, a part could wait out the limit and leave between ticks, with
  the ticks it waited through sending nothing. The member who takes the
  room's snapshots also used to take one early after about 2,000 keystrokes,
  and the timing of that snapshot gave the count away. With Steady on it now
  counts the edits the room stored, which anyone watching sees go out anyway.
  If you leave the room, typing that hasn't gone out yet is dropped: up to 400
  ms waiting for its tick, plus anything still queued because the connection
  was down or a key hadn't arrived. Tabs on 0.5.6 and earlier read the padded
  frames as usual. The threat model and the button's tooltip now say exactly
  this.
- **A member could shift where everyone else's typing lands.** Somebody with a
  changed client could put things in the document that no editor shows, such as
  embedded objects or carriage returns. The page used the editor's positions as
  positions in the shared text, so from then on every edit by anyone landed that
  many characters to the left, and Backspace deleted the wrong ones. Nothing
  showed why, and joining again didn't cure it. Typing now lands where you type
  it, whatever the document holds, and no tab answers a hostile message with one
  of its own. An unusual line separator in a document also no longer opens a
  browser dialog in everyone's tab. By reading the code, 0.5.6 and earlier have
  this.
- **A few tens of kilobytes of markdown could freeze everyone's tab.** Some
  shapes of markdown take time that grows with the square of their length to
  parse: long runs of `*_`, big tables, lazy block quotes, deep lists. The
  preview drew the whole document on the page's own thread 150 ms after every
  change, with no limit, so any member could paste text that froze every
  other member's tab: 50 KB for about 7 seconds, 100 KB for about 40, and
  again on every later edit by anyone and on every join. A frozen tab can't
  answer a vote, so this also stopped people from removing the member doing
  it. Nothing was read or changed. The preview now draws in a Web Worker, with
  the same pipeline and the same sanitiser running inside it, so only
  sanitised HTML comes back to the page. A render that takes longer than 1.5
  seconds is stopped and the worker replaced; the preview keeps the last
  version it could draw and says the document has become too complex to
  preview, and the editor and the votes keep working. The time limit bounds
  the work but not the HTML that comes back, and 40 KB of markdown can come to
  100 MB of HTML in about a second, so past 16 million characters the preview
  also keeps the last version and says the document is too large to preview.
  A worker that doesn't load in time, on a slow network or a busy phone, is
  tried again after 2, 8 and 30 seconds, and then the preview offers a button
  to try again, rather than waiting for someone to edit. The preview used to
  draw only once edits paused for 150 ms, so while anyone kept typing it
  didn't draw at all; now, while edits keep arriving, it also asks for a
  render at least once a second. A render already under way finishes first, so
  on a document that takes close to the 1.5 second limit to draw, the preview
  moves about every 1.5 seconds. The PDF export no longer prints what the
  preview shows, which can be behind the editor: at the click it draws the
  text in the editor through the same worker, with the same time limit, size
  limit and sanitiser, and prints that render. When the text can't be drawn,
  because it is too complex or too large or the worker failed, the export says
  so and prints nothing, because a PDF of an older version would quietly leave
  out every later edit; Markdown export still writes what is in the editor. In
  two Chromium tabs on my machine the longest stall on the other member's tab
  went from 7.3 seconds to under 100 ms for 50 KB. The pipeline has drawn on
  the page's thread since 0.2.0.
- **A link in the document could act on the room's tab.** The preview stopped
  only links to other sites. A link to a fragment, such as
  `[Open the appendix](#k=...)`, was a navigation within the page, and the page
  read a key out of the address again: the writer's key replaced the one the tab
  held, and the key an everyday room keeps for a refresh was dropped, so the
  next refresh said the link was missing its key. A link to a path on this
  server, such as another room's link, took the tab out of the room without
  asking. Any member could write either, and it took one click by someone else.
  Nothing was read or sent anywhere, and the open session carried on with the
  right key. Now every link in the preview goes through one place: a fragment
  link does nothing and never touches the address, a path on this server opens
  in a new tab after a question that names it, and another site opens in a new
  tab after the question the page has always asked. A Cmd- or Ctrl-click on a
  link in the editor used to skip that question, and it goes through the same
  place now, with its address exactly as written. The pages the PDF export lays out on screen, for the few seconds
  before and after the print dialog, held a second copy of the links that
  skipped all of this, and nothing in them can be clicked now. As a second line,
  once a tab holds a room's key, a key that turns up in its address later is
  cleared and ignored, and the key an everyday room saved is put back. The
  fragment case affected 0.5.0 through 0.5.6; the path case every release since
  0.2.0.
- **A server could end a room early by saying it had been extended.** When
  someone extends a room, the server tells every page how long is left, and
  from 0.2.0-rc.2 through 0.5.6 the page took that figure as it came. One
  extension message saying a second was left ended a day-long room a second
  later on every open page, wiping each page's copy, with no warning, and the
  status line even said the room had been extended. The page compares the
  expiry a server reports on joining with the one sealed in the room's
  encrypted config, and warns if the server claims less, but this message
  never went through that check. An idle room's window was open to the same
  trick, and so was the report on joining: an idle room's window was never
  compared with the sealed one, and a server that left out the room's age
  skipped the comparison for a timed room. Now an extension can only move
  the expiry later. One that would end the room sooner than the page already
  knows it ends, shrink an idle window or name another kind of expiry
  changes nothing and shows the same warning, and so does a report on
  joining that shrinks an idle window, leaves out the room's age, or, on a
  reconnect, takes time off what the page already knew was left. A report on
  reconnecting that left out the room's sealed config, or sent one that
  wouldn't open, could also change the kind of expiry and end the room a
  second later. The page now checks such a report against the sealed config
  it already holds, keeps that config and the kind of expiry, and shows the
  warning. On a page's very first join without a sealed config, the server's
  figures are all there is, and the page takes them. Allowing for
  network delay, the page accepts a figure up to 30 seconds short without
  warning, but it never moves the expiry earlier for it. A server that runs
  the room can still delete it whenever it likes, which the threat model
  already said. What it can't do any more is pass off an early end as the
  room's own expiry. Nothing in a room was exposed. The status line also
  said "EXTENDED +1470m" for a half-hour extension of a day-long room, because
  it was handed the room's whole lifetime, and it now shows what was added.
- **One stray piece of a large update could stop a room from ever cleaning up
  its history.** An update bigger than one message travels in parts, and each
  page waits for all of them before it applies it. From 0.5.0 through 0.5.6 a
  page gave up an update whose parts stopped arriving after two minutes, and
  forgot where in the room's history those parts sat, so it never counted
  them as read. Its count of what it had read then stopped there for good:
  no snapshot covered anything after it, the server never trimmed the
  history, and the history grew until the room refused every edit, which
  takes hours to days. A tab closed halfway through sending a big paste was
  enough, with nobody doing anything wrong, and it lasted as long as the
  room did. The same code let one member hide another member's large paste
  from everyone else: a page kept at most 32 unfinished updates and dropped
  the oldest first, so 32 small unfinished pieces sent between the parts of
  someone's paste made every page drop it, and do it again on every reload.
  The person who pasted saw it on their own screen and nobody else did.

  Now a page that gives up an update doesn't count it straight away. It asks
  the server for the history again from the update's first part, because the
  rest may well be there. Only an update that runs out a second time after
  the server has answered, or that the answer brought nothing more of, is
  counted as read. That loses nothing the page could have had: it has just
  read what the history holds of the update, and nobody can read half of
  one. An ask counts as answered only once the server has replayed the
  history from the update's first part to past its last. A snapshot doesn't
  count, because a page can't tell one sent in answer from one passed on as
  it was taken. Time the page
  spent offline, frozen in the background or asleep doesn't count toward
  giving up, and it doesn't count anything while it is waiting for a key.
  Once a page has counted an update, a part it has already counted is
  ignored, and a part at a new place in the history asks for the history at
  most once more, from that part on. A page asks again at most every 10
  seconds and at most six times in any ten minutes, so nobody can keep pages
  replaying the history by sending pieces. The page sending a large update now sends every part again whenever
  it reconnects, and starts again from the first part when more than 100
  seconds passed since its previous part went out, measured on whichever of
  its clocks moved further, which covers a laptop that slept with the
  connection up. A page now keeps at most four unfinished updates from any
  one connection, dropping that connection's own oldest first, and when it
  has to drop one to stay inside its memory limit it takes it from whoever
  holds the most, so one connection's unfinished pieces can't push out
  someone else's update. Someone holding many connections at once still
  could. The memory limit now counts each unfinished update's list of parts
  as well as the data. A page also no longer waits for every update to
  finish before it takes a snapshot, since the snapshot already stops short
  of an unfinished one. Nothing in a room was exposed.

  A page also used to put an update together from any parts that carried
  its id, whoever sent them. A member who had read the first part of someone
  else's paste could send a part of their own under the same id, or a whole
  fake message first, and every other page then pieced together garbage or
  threw the real parts away. A page now puts an update together only from
  parts sent by the same connection. A tab from 0.5.6 or earlier sent only
  the parts it had left after a reconnect, which this version can't piece
  together, but this server turns such tabs away (see the note at the top of
  this release). Tabs from before 0.5.0 never sent an update in parts. So every
  tab that does sends every part again when it reconnects, and its pastes
  arrive.
- **Requests to the API are held to a size and a deadline.** A request body
  can now be at most 80 KiB, which still fits the largest restart ticket, and
  once its headers are in, every `/api` request has ten seconds for its body to
  arrive and its answer to be ready. Sending the answer is covered by the write
  limit below. Until now a body could be up to 1 MiB and
  take as long as it liked. This shipped first in 0.5.5.
- **A connection can no longer hold memory by never finishing its request.**
  The HTTP server hyper needs a timer to enforce its header timeout, and the
  way RÚNA started it gave it none. So a connection that sent part of a
  request's headers and stopped was kept open forever, with up to about 400 KB
  of buffer behind it, and a kept-alive connection that went quiet stayed open
  just as long. In a local test 1,000 such connections held 425 MB, and about
  5,000 from one source would have passed the 2 GB the deploy allows the
  service. On the clearnet side Caddy meets those connections first, but where
  the onion service is turned on, Tor connects straight to RÚNA. RÚNA now runs
  its own accept loop on both listeners: a request's headers have ten seconds
  to arrive and can be at most 16 KiB, and a kept-alive connection closes after
  ten idle seconds. With that, 1,000 such
  connections held about 27 MB and were all closed ten seconds later. When the
  service stops, open HTTP connections get ten seconds to finish, after the
  restart countdown and handover, which are unchanged. The Caddy vhost the
  deploy installs now caps `/api` request bodies at 96 KB and lets go of an
  idle connection to RÚNA after 5 seconds, before RÚNA closes it, since a POST
  sent on a connection RÚNA is closing would fail with a 502. The deploy still
  leaves an existing vhost alone, so on a box that already runs RÚNA those
  lines go in by hand; the deploy prints them, and `docs/DEPLOY.md` lists the
  limits and the lines. On a first deploy it now puts the real host name in
  the vhost it appends, and builds and checks the new Caddyfile before
  renaming it into place. A failed accept, such as running out of file
  descriptors, now reaches the log. This shipped first in 0.5.6.
- **A client that never read its answer could keep its connection open for
  good.** Once a request's headers were in, nothing limited how long the
  answer could take to go out, so a client that asked for something and then
  stopped reading held the connection, and for a static file a second file
  descriptor, until the process exited. Enough of them used up the descriptors
  both listeners share, and then nobody could load the page, join a room or
  bring a room back after a restart until the client let go. Rooms already
  open kept working. Every release had this, and through the onion listener
  Tor connects straight to RÚNA, so Caddy was no buffer there. Now a write
  that makes no progress for 30 seconds drops the connection
  (`RUNA_HTTP_WRITE_STALL_SECS`). It counts time without progress, not the
  length of a download: RÚNA asks the kernel to wake it as soon as most of
  what it handed over has gone out, so visitors fetching the editor bundle
  at 10 KB/s and up finish it. Each listener also serves at most 128 HTTP
  connections at once (`RUNA_MAX_HTTP_CONNECTIONS`), enough for about a
  hundred people loading the app together, and one client at most 64 of them
  (`RUNA_MAX_HTTP_CONNS_PER_IP`), enough for a classroom behind one address.
  When a listener is full it is shared out fairly: a newcomer whose client
  holds at least two fewer connections than the biggest holder takes that
  holder's oldest one, whatever the holders are doing with theirs, and a
  newcomer that would become the biggest holder is turned away. An IPv6
  client is counted in its /64, /56 and /48 together, so one /48 can't pose
  as thousands of clients. The biggest holder gives way first, and under
  attack that can be an office behind one address or a Tor Browser loading
  the page, whose oldest downloads are then cut. Someone with as many IPv4
  addresses, IPv6 /48s or Tor circuits as the listener has places can still
  fill it. Each listener
  has its own places, so a flood on one leaves the other serving, and both
  stay far below the descriptor limit. On the onion listener a client is a
  Tor circuit, and the deploy now has tor tear down a circuit that opens more
  than 64 streams at once. Behind Caddy, where every connection comes from
  Caddy, a client is its forwarded address and what counts is its requests in
  flight. The memory ceiling in `deploy/runa.env`, `docs/DEPLOY.md` and the
  server's `worst_case_mib` now counts these connections at 544 KB a place,
  from a measurement on Linux with the kernel's buffers included. The memory
  ceiling entry below has the whole sum, and says what to change on a box that
  kept an older `runa.env`. The write limit and the caps shipped first in
  0.5.6, with the old sizing.
- **One client could be counted as holding fewer connections than it did.**
  Releasing a connection's place and taking a new one for the same address at
  the same moment could lose the new one from the count, so a busy client
  could drift past its share of websockets (`RUNA_MAX_CONNS_PER_IP`). Every
  release had this; I found it with a stress test, not in the wild. The count
  is now updated in one step. This shipped first in 0.5.6.
- **The documented memory ceiling wasn't one.** `deploy/runa.env` and
  `docs/DEPLOY.md` gave the worst case as about 1549 MB under the unit's
  `MemoryMax=2G`, and a process the cgroup kills takes every live document with
  it. Three things clients control were missing from that sum. The server raises
  every connection's queue to at least two frames, so the shipped
  `RUNA_MAX_QUEUE_KB=1024` was really 2048, and that alone put the sum over 2
  GB. Each connection could also hold an unfinished message in the websocket
  layer for as long as it liked, up to twice the frame limit, and twice that
  again when the message came in fragments: on the counting harness, 60
  connections held 130 MiB with one unfinished frame each and 253 MiB with
  fragments. And a member who joined late and asked for the room's history got a
  copy of the whole log, held until it was sent, even after a snapshot had freed
  those entries from the log: from one address, in one room it made itself, I
  measured 398 MiB of heap while the history budget never went past 30 MiB. Now
  the websocket layer takes a message only a little larger than the frame limit,
  so the same 60 connections hold 70 MiB and 134 MiB. A joined connection that
  finishes no message for three minutes is closed with the new code 4015; the
  page sends a presence update every 10 seconds and pings every 15, so it never
  sees that. A connection that stops reading its socket used to leave the server
  waiting on one write for good, with the idle timer never looked at; a write
  that takes longer than three minutes now ends the connection too. The history
  for a late joiner is read from the log as fast as their connection takes it,
  so nothing is held outside the log while it waits, and if a snapshot compacts
  the log partway through, they're sent that snapshot and the rest after it, so
  they still get the whole document. The same test against the fix peaked at 51
  MiB. Part of the old figure was connections the room had already dropped for a
  full queue: the replay kept them open and kept sending to them until it ran
  out. A replay now stops as soon as its member has left the room, whether or
  not it is waiting for queue space. The message a page joins with, up to 1 MiB
  of it, also stayed in memory for as long as its connection did, and nothing
  counted it. It is dropped now once it has been answered. The sum itself was
  also too low in six places. The history budget counted only the bytes of each
  frame, and it now charges 176 bytes more for every entry, for its record and
  its allocations. The sum also counts the whole budget twice, because the
  allocator can be left with as much again in holes between the entries, which
  it can neither fill nor give back: on Linux, members who stopped reading and
  read on later made 382 MB of history hold 737 MB. That factor is what I
  measured, and I can't rule out a worse pattern, so the unit's caps stay above
  the sum. The sockets of connections that have ended count too; they have their
  own entry below. The websocket
  layer's three buffers grow by doubling and never shrink, so one connection's
  can reach 6 MiB, and each is counted at twice what it may hold. The rate
  limiters' tables count 40 MB. The threads that read files are now eight at
  most and count 16 MB, because the server locks its memory and each thread's
  whole stack is then resident. The server prints its own worst case at boot as
  `worst_case_mib`, and on Linux it now logs an error if that is over the memory
  limit it runs under. The values shipped through 0.5.6 come to 6019 MB with the
  onion service on, so the shipped ones are now 256 MB of history and 168
  connections (42 from one address) with a 2048 KB queue. With the records of
  ended rooms and the HTTP connections, both in their own entries, and the
  kernel's socket buffers in the entry after this one, that is 2180 MB, under
  the unit's new `MemoryHigh=2200M` and `MemoryMax=2560M`. Tests fail if the
  files that state these figures drift apart. The Dockerfile's defaults said
  they suited a 256 MB container and allowed about 2 GB; they now come to 493 MB
  with 30 connections, 64 MB of history and 32 HTTP places, and a test holds
  them to the 512 MB container they say they suit. **A server set up before this
  keeps its own `/etc/runa/runa.env` through a redeploy, so three lines there
  have to be changed by hand:** `RUNA_MAX_TOTAL_LOG_MB=256`,
  `RUNA_MAX_CONNECTIONS=168` and `RUNA_MAX_CONNS_PER_IP=42`. The deploy warns if
  they don't fit. All of this has been in every release since 0.2.0-rc.2.
- **A dropped connection went on holding memory for five minutes.** When a
  member stops reading, the room drops them within seconds and their place is
  free again. The kernel kept their socket, though, with everything they hadn't
  taken, and went on offering it for five and a half minutes. Someone who
  joined, stopped reading, got dropped and joined again could pile those up: 155
  places used that way left 10,850 sockets and 425 MB in the kernel after five
  minutes, in a test on Linux, still growing and counted by nothing. That memory
  belongs to every TCP connection on the box, so with the limits a 4 GB machine
  has, another visitor's page load took up to 12 seconds meanwhile. Now the
  client gets up to 30 seconds without taking a byte, and two minutes in all,
  and then the connection is reset, which frees the memory. The same test now
  holds 8 MB. Someone on a slow link still gets the last thing they were sent,
  which can be their room's new link or their restart ticket, and a member who
  was typing when they were closed is less likely to lose it to a reset. At most
  as many of these sockets as there are websockets are kept at once, and past
  that whoever holds the most of them loses one of their own. 0.5.6 has the same
  gap, but a dropped member keeps its place there until the write limit, so it
  is far slower to use. The quick drop that made it cheap is new in 0.6.0.
- **A held connection could fill the box's TCP memory.** While the room's
  sending budget holds a member's message, the server stops reading that
  connection, and Linux let the sender keep filling the connection's receive
  buffer, which it grows on its own up to 6 MB. Nothing counted that memory:
  in a test on Linux, 184 connections held this way kept about 300 MB in the
  kernel and pushed the whole host's TCP memory to its hard limit, past which
  every TCP connection on the box, Caddy's and tor's included, is refused
  buffer space. Released versions had a smaller form of it, through a
  connection whose writes had stalled. RÚNA now gives every connection a
  fixed receive buffer, `RUNA_SOCKET_RCVBUF_KB` (64 KB by default), set on
  both listening sockets, which the kernel does not grow; the same test then
  held 18 MB, and moved as much traffic as before. The way out had the same
  gap: a slow reader left RÚNA's writes queued in the kernel, 53 to 80 MB
  for 128 websockets in a test, so every connection also gets a fixed send
  buffer, `RUNA_SOCKET_SNDBUF_KB` (64 KB), which held that to 16 MB. The
  proxy's own sockets grew the same way, so the deploy now caps the kernel's
  buffer autotuning for every socket on the box at 1 MB, which still moves
  7 MB/s over a 100 ms round trip. The memory ceiling counts both of the
  kernel's queues for each websocket. The fixed buffers cap a
  connection at about the buffer divided by the round trip, which is ample
  with the proxy on the same host or in the same region; `docs/DEPLOY.md`
  gives the rule for a proxy farther away.
- **One address could fill the history budget every room shares, and then no
  room could take an edit or compact its way out.** The server holds at most
  `RUNA_MAX_TOTAL_LOG_MB` of history across all rooms. Someone who made rooms
  of their own, filled each to its 32 MiB limit and left them alone could hold
  all of it for as long as the rooms lived, which is up to 30 days; at the
  deploy values that took one address about 70 minutes. From then on every
  room on the server refused every edit with 4004, and since a refused edit is
  not relayed either, live editing stopped too. The snapshot that would have
  freed space was refused as well, because it reserved its own size before
  giving back the entries it replaced. With a 4 MiB budget I reproduced it:
  another room's 200-byte edit and the full room's own snapshot were both
  refused. Now a snapshot asks the budget only for what it adds, and gives
  back what it frees, so one that makes a room smaller is always taken. And
  half of the budget is set aside as a floor for each room
  (`RUNA_MAX_TOTAL_LOG_MB / 2 / RUNA_MAX_ROOMS`, 512 KiB at the defaults): a
  room always gets its floor, and only what it holds above that comes from
  the half all rooms share. At the shipped deploy values the floor is 256 KiB.
  Filling the shared half no longer stops anyone else's room from taking
  edits up to its floor, but it is still easy: the shared half is 128 MiB at
  those values, which one address can fill in minutes. While it is full, a
  room holding more than its floor between snapshots is refused edits until
  its next snapshot, and a room whose document alone is larger than its
  floor is refused edits for as long as the shared half stays full, since
  each edit after a snapshot needs the shared half again. So this keeps
  small rooms working and ends the stuck snapshot, and it does not make the
  attack harmless for large documents. I didn't limit how many rooms one
  address may keep alive, because that would mean remembering addresses for
  the life of a room, and the server forgets them once its rate limits no
  longer need them. This has been in every release since 0.2.0-rc.2.
- **The limits on how fast one connection may send never limited.** Each
  connection is meant to be held to 100 frames and 1 MiB a second, with a burst
  of twice that, and closed with 4002 when it goes past. From 0.2.0 through
  0.5.6 that never happened. The limiter keeps a table of buckets and, when the
  table is full, keeps the most-throttled half. A connection's own table holds
  one bucket, and half of one is none, so every frame after the first threw the
  bucket away and started a full one. On the 0.5.4 build I sent one connection
  5,000 frames in 26 milliseconds and then 10 MiB in 11, and the server answered
  every frame. So one connection could send as fast as the server could read.
  That costs the server CPU and bandwidth, and someone inside a room could
  flood the others until the server dropped them for a full queue. Nothing in
  a room was exposed, and the other limits held: the size of a frame, 64
  connections from one address, and the caps on a room's history. The limiter
  now never drops a bucket to make room for the key that owns it, and always
  keeps at least one. Before turning the limits on I checked them against what
  the page sends, and it already holds its edits to half of what the server
  allows.
- **The server's memory of destroyed rooms is bounded now.** The server
  remembers each room it destroys, at first so its id was never reused and,
  since 0.5.0, so a restart ticket for it is refused. It kept those records for
  a day and only began trimming them, by scanning all of them on every
  removal, once it held a few thousand. Below a day nothing
  was ever dropped, so the only limit was how fast rooms could be made and
  destroyed. Someone with a large IPv6 range, which is free to get, could stay
  inside the per-address limits and pile up millions of records over a day,
  close to the reference deployment's memory limit, and every removal past the
  threshold got slower. A record only has to outlive the tickets it refuses,
  which last ten minutes, so the server now keeps each for fifteen minutes and
  drops them in order, at constant cost. Live rooms and records together are
  capped, and when the cap is reached the server refuses new rooms for a while
  instead of forgetting a record early, which would let a held ticket bring
  back a destroyed room. The cap is 64 records for each room the server
  allows, and never fewer than 65,536, about 10 MB at the defaults, and the
  memory ceiling the server prints at boot counts it. Room ids are random
  128-bit values, so nothing else depends on the records. A record for a
  room that came back after a restart is also kept past its fifteen minutes
  if the server's wall clock has been set back meanwhile, until every ticket
  it refuses has expired by that clock, since that is the clock a ticket's
  expiry is read from. I found this in review and have not reproduced the
  memory growth. This was in every release since 0.2.0-rc.2.
- **Members who stop reading can no longer hold up everyone else's restart
  ticket.** When the server restarts, it hands every member of every open room
  a ticket that brings the room back on the next process. It used to send them
  one member at a time and wait up to two seconds for each, with no limit on
  the total. Someone could fill a room of their own with connections that asked
  for its history and then stopped reading, and each of those cost the handover
  two seconds. On a local run with 28 such connections, 8 of 10 honest rooms
  got their tickets 54 seconds after the countdown ended. The reference
  deployment leaves 30 seconds between the end of the countdown and systemd
  stopping the process, and a room whose members get no ticket ends. The
  server now issues every ticket first and sends them all at once, waiting at
  most two seconds in all, so a slow member only costs its own ticket. This was
  in every release with restart tickets, from 0.5.0.
- **A member on a slow link now gets their restart ticket even behind a
  backlog.** When the server restarts, every member still connected is handed a
  ticket that brings their room back on the next process. The ticket went to the
  back of everything already waiting to be sent to that member, and the process
  stops a few seconds after handing the tickets out. A member on an ordinary
  mobile link who was receiving a large paste, a history replay or someone's
  flood at that moment never got to the ticket, and their page said the room was
  gone. One member could do that to the others on purpose by writing heavily
  just before a restart and then not presenting their own ticket. The server
  counted the room as handed over all the same, because the ticket had been
  queued. Now the ticket goes ahead of everything waiting, and the backlog is
  thrown away, since the room on the next process starts empty and every page
  sends its whole copy again. The one thing sent before the ticket is a removal
  or a change of link still in the queue, because it holds that member's only
  copy of the new link. A room counts as handed over only once a ticket has
  actually been written to a member's connection. On a local run at 64, 256 and
  512 KiB a second, the member lost the ticket every time before and got it
  every time after. What the operating system has already buffered for the
  connection still arrives first, so on a very slow link the ticket can take a
  while to arrive, but it is no longer thrown away. This was in every release
  with restart tickets, from 0.5.0.
- **A page that reconnects in the last seconds of a restart no longer loses
  its room.** After handing out the restart tickets, the stopping server kept
  answering for up to three seconds while anyone was still connected, and it
  still let people join. A page reconnects a quarter of a second after being
  told about the restart, so it often joined the room on the old server, and
  that successful join made it throw its ticket away. The old server then
  stopped, and the page reached the new one with nothing to present, so it was
  told the room was gone. Everyone in a room reconnects on the same schedule,
  so the whole room ended, which is what the tickets exist to prevent. One
  idle connection from anyone was enough to keep the old server answering for
  those three seconds. Now the server takes nobody in once the tickets start
  going out, the page keeps its ticket until it joins the room as it came back
  on the new server, a page told to wait tries again later instead of
  joining, and presenting a ticket gives up after eight seconds instead of
  leaving the page on "connecting". The new server also makes no new shared
  rooms for its first minute, so someone watching for a shared room's name
  can't create it before the members' pages bring the room back; creating a
  shared room in that minute says to try again in a minute. This was in every
  release with restart tickets, from 0.5.0.
- **A room brought back after a restart now follows the newest ticket.** When
  the server restarts, each member is handed a ticket that brings their room
  back on the next process, and a room that is destroyed after that is
  remembered so the ticket can't bring it back. That memory is only in the
  running process, and tickets last ten minutes. So if the server restarted
  twice inside ten minutes, a ticket from the first restart still worked on the
  third process: a room destroyed in between came back, empty, under its old
  link. With removals, which are new in this release, someone removed in between
  could have used their older ticket to bring the room back under the passphrase
  they were removed from, and everyone holding the new one would have been
  refused. Now a ticket from a later restart replaces a room brought back from
  an earlier one, and closes the connections that joined it under the old way
  in, so they join again with what they hold. When someone is removed or the
  link changes in a room brought back in the last ten minutes, everyone who
  approved it is handed a newer ticket right away, so even if the server then
  crashes and hands out nothing, the removed person's older ticket loses to
  theirs. Someone who arrived during the vote and wasn't given the new link gets
  no ticket, then or at the next stop, because a ticket holds enough to guess a
  passphrase offline. Without that, a crash left the removed person's ticket the
  newest one, and anyone who had missed the removal, still holding the old link,
  would join that room and their page would send it everything they had. What's
  left is the few seconds between the removed person bringing the room back and
  the first person who stayed reconnecting, up to about 20 seconds after the
  server is back, which the threat model spells out. In that time the removed
  person can't change the link of the room they brought back, because a room
  takes no removal and no link change for its first minute after a restart. The
  page now hands its ticket to the server before it joins again, not only after
  being turned away, so the newer ticket wins even when the older one would
  still let it in. A ticket from the same restart or an earlier one changes
  nothing. The destroyed-room case can't be closed without the server writing to
  disk, which it never does, so the threat model now says plainly that two
  restarts inside ten minutes can bring a destroyed room back as an empty room
  under its old link. Nothing that was written in it comes back. This was in
  every release with restart tickets, from 0.5.0.
- **Two people creating a shared room with the same name at the same moment
  can no longer both get it.** The server checked whether the name was free
  and then claimed it as two separate steps, so two creates arriving together
  could both pass the check. Both got a room, and the name led to whichever was
  stored last, so one of them shared a name that opened the other's room and
  refused their passphrase. Removing either room later took the name away even
  when it led to the other one, which left a live room nobody could find by
  name and its name free for anyone to take. It needed someone's exact name and
  timing to the microsecond, and it never exposed what was written in a room.
  A name is now claimed in one step, and a room takes its name with it only
  while the name still leads to that room. This was in every release since
  0.2.0-rc.2.
- **The server no longer lets on whether an unlisted room exists when a
  socket's first message is something other than a JOIN.** A wrong key and a
  missing room have always been meant to get the same answer: 4001 after the
  same quarter-second pause. That held for a JOIN, but not for anything else.
  If someone holding a room id sent a Ping, a Text frame or a Close first, or
  nothing at all for ten seconds, a live room dropped the connection at once
  while a missing one waited and sent 4001. An oversized JOIN got 4004 at once
  from a live room and 4001 from a missing one. And the 30-a-minute limit on
  guesses from one address was charged only for live rooms, which someone could
  read back by using up their own budget on rooms they made themselves. None of
  this needed the key or cost anything, so a room could be polled to learn when
  it ended. It never revealed anything written in a room. Every one of those
  answers is now the same for a live room and a missing one, and a guess costs
  the same either way. This was in every release since 0.2.0-rc.2.
- **A client can no longer write lines of its own into the server's log.**
  When everyone in a room agrees to destroy it, the server logged the request
  id the clients had acked, exactly as the client sent it. Someone alone in a
  room they made is everyone in it, so they could choose that id, and a newline
  in it started a new log line. Under systemd each line is its own journal
  entry, so they could add lines that looked like the server's, including one
  that seemed to log a visitor's address, which the threat model says never
  happens. Terminal escape codes went through too. It only ever wrote the
  sender's own text, never anyone else's data. The server no longer logs the
  id. I went through every other log line as well: none of them carries
  anything a client chose, and none logs an address. This was in every release
  since 0.2.0-rc.2.
- **Dependency install scripts no longer run in CI, the release build or the
  Docker build.** Four packages in the web lockfile ship install scripts
  (esbuild and fsevents for development, and core-js and es5-ext through the PDF
  export library), and every `npm ci` ran them on jobs that hold signing and
  publish credentials. None of them is needed, so `web/.npmrc` now turns them
  off and the Docker build copies it in before it installs. The built bundle is
  byte-identical with and without them. I also changed the release workflow so
  each job gets only the permissions it uses, instead of write access to
  everything, and so that the container image is pushed only once the release
  binaries have built.
- **url 2.5.9, clear of an advisory published in November 2026.**
  RUSTSEC-2026-0592 is a stack overflow in `Url::origin()`: a `blob:` URL
  nested thousands of times makes it call itself until the process aborts.
  The server binary never contained the `url` crate. Only the test suite's
  HTTP client pulls it in, so no released build could reach it. I cleared it
  anyway, because the weekly advisory check on `main` had been failing on it
  since 23 November, and that check has to be green to mean anything. The
  bump brings `form_urlencoded` 1.2.3 with it, which the server does use to
  read query strings. This shipped first in 0.5.5.
- **The passphrase strength check gave credit for repetition and for obvious
  patterns.** A shared room's passphrase has to reach 50 bits by the check's
  estimate. From 0.2.0-rc.2 through 0.5.6 it counted every word of letters as 11
  bits, as if each had been drawn from the 2048-word list Generate uses, so one
  short word typed five times passed, and so did "aaa aaaa aaaaa aaaaaa
  aaaaaaa", "qwe rty uio asd fgh" and "one two three four five". A phrase with
  any other character was scored as if every character were new and random, so a
  repeated pattern passed, and so did "P@ssw0rd!", "Summer2024!",
  "1qaz2wsx3edc", "the_cat_sat_on_the_mat", "Butterfly2024!" and
  "John_F_Kennedy_1963". Now only a word from Generate's list is worth 11 bits,
  and a word counts once however often it appears. Any other word of letters
  counts as a dictionary word someone chose, 8 bits at three letters and 10 from
  four to twelve, and a longer run of letters counts as words typed without
  spaces, at 1.5 bits a letter. The check also knows a set of patterns and gives
  each of them little: a piece repeated end to end, runs like "abc" or "321",
  walks along the keyboard and two of them woven together ("q1w2e3r4"), a word
  that only extends another one in the phrase, number words, years, and a short
  list of common password words with capitals, l33t spellings and digits or
  symbols around them. A run of letters in a script without capitals, such as
  Japanese, Chinese, Korean, Arabic, Hebrew, Thai or Hindi, is worth what a
  lower-case word of the same length is. Each of those letters used to count as
  a random symbol, so one everyday phrase of ten letters passed. The digits of
  every script are read as ordinary digits. When a phrase's pieces look like
  words, it also scores it with the words pulled apart at marks, underscores,
  capitals and digits, and keeps the lower score. It reads full-width letters as
  ordinary ones for the estimate, and keeps the lower of that score and the
  score of what was typed. It's still an estimate without a full dictionary. A
  famous phrase of ordinary words can pass, and so can a phrase with pieces that
  don't look like words to it, such as a name in mixed case or an abbreviation
  beside a single word, or a l33t spelling of a word that isn't on either list.
  A random password of small letters and digits alone is refused more often than
  one with capitals, about one in ten at 16 characters. A random passphrase in
  Chinese or Japanese is refused below 34 characters, although it would be
  strong enough much sooner, because the check can't tell that one of those
  characters carries more than a letter does. The threat model says exactly what
  the check counts and what it can't see. Generate draws five different words
  from its list, so what it makes always scores 55 and passes, and the same
  words joined by underscores or capitals score at least 50: a Generate word
  that is also a number word or a common password word ("Twelve", "Google") is
  worth a list word wherever it stands, and number words are cheap only three or
  more in a row. The check runs when a room is made, and in this release also
  when a new passphrase is chosen for a room and when each member checks that
  new passphrase, so a passphrase a room already uses keeps working.
- **serde_json 1.0.157 and ed25519-dalek 3, clear of four advisories published
  in December 2026.** RUSTSEC-2026-0650 lets a crafted document overflow the
  stack when it is parsed into a `serde_json::Value`. When I first wrote this
  entry I said the server never parsed what a client sends into a `Value`. That
  was wrong. It read the small JSON bodies of three frame types that any joined
  client sends (a sync request, a TTL extension and a purge acknowledgement)
  into a `Value`, so from 0.2.0-rc.2 through 0.5.4 anyone could create a room,
  join it and stop the whole server with one frame of about 176 KB, losing every
  room on it. 0.5.5 fixed it with this bump and by reading those bodies into
  fixed types, with a test that sends the crafted document in each, and it is in
  the 0.5.5 notes below. This release also ignores any of those bodies over 4
  KiB; honest ones are under 200 bytes. The request bodies of the HTTP API were
  always read into fixed types, and the published payload aimed at each of them
  is refused without harm. RUSTSEC-2026-0649 and RUSTSEC-2026-0659 need a
  `RawValue` or a map keyed by `bool`, and the server uses neither.
  RUSTSEC-2026-0620 is a wrong answer from curve25519-dalek's AVX-512 code,
  which only a nightly compiler builds; RÚNA builds on stable, so the removal
  votes' Ed25519 checks never ran that code. ed25519-dalek 3 moves to
  curve25519-dalek 5.1, which fixes it, and keeps the same strict verification.
  Five crates the lockfile held had also been withdrawn by their authors, and
  the advisory check refuses those: `ecdsa` 0.17.0, whose fix is for P-521 and
  leaves the P-256 vote checks unchanged, `pin-project-lite`, and `serde` with
  `serde_core` and `serde_derive`. The weekly check on `main` had been failing
  on all of this since 14 December. On the page's side, only build and test
  tools changed: Vite 6.4.6, whose development server could run code for anyone
  who could reach it over the network, `ws`, `cross-spawn`, `semver`, and
  `minimatch` through typescript-eslint. None of them ships in the page.
  parse5, which the new preview worker uses to read formulas, is at 8.1.1, clear
  of GHSA-wp8c-jm64-5g84. With the older version one formula could stop
  everyone's preview, and no release has shipped it in the page.

## 0.5.6

### Security

- **HTTP connections are held to deadlines and a cap.** Until now a
  request's headers could take as long as they liked to arrive, a kept-alive
  connection could sit idle for good, and once a request was in, nothing
  limited how long its answer took to go out. A client that stopped partway
  kept its connection and the memory behind it until the process exited, and
  enough of them could stop the server taking anyone new on either listener.
  Rooms already open kept working. Both listeners now run RÚNA's own accept
  loop: a request's headers have ten seconds to arrive and can be at most
  16 KiB, a kept-alive connection closes after ten idle seconds, and a
  connection whose answer moves no byte for 30 seconds is closed
  (`RUNA_HTTP_WRITE_STALL_SECS`). That limit counts time without progress, not
  the length of a download, so a slow reader who is still reading isn't cut.
  Each listener serves at most 128 HTTP connections at once
  (`RUNA_MAX_HTTP_CONNECTIONS`) and one client at most 64
  (`RUNA_MAX_HTTP_CONNS_PER_IP`). A full listener is shared out fairly: a
  newcomer whose client holds at least two fewer connections than the biggest
  holder takes that holder's oldest one, and an IPv6 client is counted in its
  /64, /56 and /48 together. The biggest holder gives way first, which under
  heavy load can be an office behind one address or a Tor Browser loading the
  page. Behind Caddy a client is its forwarded address and what counts is its
  requests in flight. When the service stops, open HTTP connections get ten
  seconds to finish, after the restart countdown and handover. The `/api`
  deadline from 0.5.5 covers the answer being ready; sending it is covered by
  the new write limit. Everyone running 0.5.5 or earlier should update.
- **The onion listener no longer waits on one connection to take the next.**
  It read each connection's PROXY line before accepting the next one, so a
  local connection that sent nothing held up the Tor visitors behind it. It
  now reads the line in each connection's own task.
- **An address could be counted as holding fewer websockets than it did.**
  Releasing one connection's place and taking another for the same address
  at the same moment could lose the new one from the count, so an address
  could end up past `RUNA_MAX_CONNS_PER_IP`. I found it with a stress test.
  The count is now updated in one step.

### Changed

- If RÚNA is updated while a tab is open, the tab now says so and asks you to
  reload it. It keeps your text on screen, and asks you to copy what you need
  and the room's link first. This needs a server that sends the notice, which
  comes in a later release; nothing changes with a 0.5.6 server.

### Deploy

- A kept `/etc/runa/runa.env` needs no change: the new limits have defaults,
  and the HTTP connections add at most about 104 MB with the onion service on
  (`docs/DEPLOY.md`, "Sizing").
- The Caddy vhost the deploy installs now caps `/api` request bodies at 96 KB
  and lets go of an idle upstream connection after 5 seconds, before RÚNA
  closes it. The deploy leaves an existing vhost alone, so on a box that
  already runs RÚNA add `request_body /api/* { max_size 96KB }` and
  `transport http { keepalive 5s }` by hand; `docs/DEPLOY.md` lists them.
- The torrc the deploy writes for the onion service now sets
  `HiddenServiceMaxStreams 64` and `HiddenServiceMaxStreamsCloseCircuit 1`.
  Run the deploy again with `RUNA_ONION=1` to pick it up.
- A failed accept, such as running out of file descriptors, now reaches the
  log.

## 0.5.5

### Security

- **serde_json 1.0.157.** It fixes RUSTSEC-2026-0650, RUSTSEC-2026-0649 and
  RUSTSEC-2026-0659, published in December 2026. The server also reads the
  small JSON bodies a joined client sends (a sync request, a TTL extension and
  a purge acknowledgement) into fixed types rather than a general JSON value,
  and a test sends crafted JSON in each of them. Everyone running 0.5.4 or
  earlier should update.
- **Requests to the API are held to a size and a deadline.** A request body
  can now be at most 80 KiB, which still fits the largest restart ticket, and
  once its headers are in, every `/api` request has ten seconds for its body to
  arrive and its answer to go out. Until now a body could be up to 1 MiB and
  take as long as it liked.
- **Withdrawn crates replaced.** `pin-project-lite` 0.2.17 and `serde`
  1.0.229 had been withdrawn by their authors, and `url` moves to 2.5.9 for
  RUSTSEC-2026-0592, which only the test suite could reach.

## 0.5.4

### Security

- **The onion service runs a maintained Tor.** `RUNA_ONION=1` installed tor
  from Ubuntu, which keeps it in universe without routine security updates:
  24.04 still had 0.4.9.11, which a remote peer can crash (CVE-2026-87724) and
  which lacks the high-severity onion-service fixes of 0.4.9.14. The deploy now
  takes tor from the Tor Project's repository, trusting its signing key only
  after checking the published fingerprint, and lets unattended-upgrades keep
  it current. Run the deploy again with `RUNA_ONION=1` to move an existing box.
- **Caddy keeps itself patched.** Caddy's official apt repository is outside
  unattended-upgrades' default list, so the hosted box stayed on 2.11.7 while
  2.11.8 and 2.11.9 carried security fixes. Where Caddy comes from that
  repository, the deploy now adds it to unattended-upgrades.
- **Five vulnerabilities fixed in 0.5.0 are now published as advisories.**
  They affected 0.2.0-rc.3 through 0.4.0: a cross-site lockout (Medium), a
  room-wide join lockout, a shredded room that could stay open, a shred vote
  any member could cancel, and passphrase rooms that silently used PBKDF2 in
  place of Argon2id (all Low). `docs/SECURITY.md` lists each one with its
  severity; anyone still running 0.4.0 or earlier should upgrade.

## 0.5.3

### Changed

- **RÚNA now lives at [github.com/vardrlabs/Runa](https://github.com/vardrlabs/Runa).**
  The repository moved from `icrkdev/Runa` to the Vardr Labs organisation, and
  old links and clones redirect. Two things move with it and matter for
  verification. Images from this release on are published at
  `ghcr.io/vardrlabs/runa`; earlier ones stay at `ghcr.io/icrkdev/runa`, whose
  `latest` stops at 0.5.2. Releases from this one on are signed as
  `vardrlabs/Runa`, so `docs/SECURITY.md` now gives the identity for each.

## 0.5.2

### Security

- **A release can no longer go out unsigned without failing.** The signing
  steps now check that every binary and bill of materials has its `.sig` and
  `.pem` beside it, instead of trusting cosign's exit status. The first
  automated update of the pinned actions would have moved cosign from 2.5.2
  to 3.0.6, which ignores the flags those files come from and still exits
  successfully, so the next release would have shipped nothing to verify.
  cosign stays on 2.5.2, named explicitly, until the move to its bundle
  format is made on purpose together with `docs/SECURITY.md`.
- **The fuzz job asks for nightly by name.** The same update pinned it to the
  commit of the toolchain action's `stable` branch, which differs from
  `nightly` only in its default, so fuzzing would have run on stable and
  failed. Every toolchain step now says which toolchain it wants.
- **Actions moved to their current releases:** checkout 7, setup-node 7,
  upload-artifact 7, download-artifact 8, the Docker build actions, and
  action-gh-release 3, still pinned to commit SHAs. download-artifact now
  fails the release on a digest mismatch rather than warning.

### Fixed

- **WebKit on Linux could hang a room on CONNECTING.** GNOME Web, WPE and
  Playwright's WebKit build Ed25519 keys on libgcrypt, which drops leading
  zero bytes, so about one key generation in 128 fails with OperationError.
  The client tried Ed25519 once as a probe and then again for real, and when
  the second attempt failed the room never opened. It now uses whichever key
  it managed to make, and falls back to ECDSA P-256 for that session if
  Ed25519 fails. Safari on macOS and iOS uses a different crypto library and
  was not affected. This was the intermittent WebKit failure in CI.

## 0.5.1

### Security

- **tokio 1.54.1, clear of two advisories published in October 2026.**
  RUSTSEC-2026-0386 lets tokio's `AsyncFd` constructors leave the I/O driver
  pointing at freed memory. RÚNA never creates an `AsyncFd`, and nothing it
  depends on does either, so no released build could reach it. It is cleared
  anyway, because the advisory check fails on it, and a check that fails for
  a reason that does not apply is a check people learn to ignore. The bump
  goes past 1.54.0 on purpose: that release has a use-after-free in
  `tokio::time::Interval` (RUSTSEC-2026-0384), and the server ticks an
  `Interval` for its room scheduler and for forgetting rate-limit entries.
  1.54.1 fixes it, and 1.54.0 has been withdrawn from crates.io.
- **vitest 4.1.12** (GHSA-qxg6-89mg-rqv8). Development only: the flaw needs
  vitest's mocker plugin on a dev server someone else can reach, and RÚNA's
  tests use neither. The shipped web bundle is byte for byte the same.
- **CI and release actions pinned to commit SHAs.** Every third-party action
  in the CI, release and fuzz workflows now names a full commit SHA, with its
  release tag in a comment, and Dependabot proposes the updates weekly. The
  release job holds the keyless signing identity and the GHCR push token, so
  an action whose tag was moved upstream could otherwise have signed or pushed
  an image of its own. Nothing suggests that happened; this closes the door.

### Fixed

- **`docs/PROTOCOL.md` described presence wrongly.** It said message `0x06`
  carries a y-protocols awareness update. It never has: presence has been an
  encrypted JSON frame of RÚNA's own since 0.1.0, and the receiver derives the
  sender's name from the roster rather than trusting the frame. The table now
  gives the real fields and how each is checked, so a compatible client can be
  written from the spec.

### Removed

- **`y-protocols`**, a dependency nothing imported. It is gone from the web
  client, `NOTICE` and `docs/ATTRIBUTION.md`. The bundle is unchanged, since
  nothing in it came from that package.

## 0.5.0

### Security

- **Join will not open a disguised or unencrypted link.** A link such as
  `https://runa.vardrlabs.com@elsewhere.example/…` leads to the host after the
  `@`, so Join now refuses any link with an `@` in its address and says where
  it really goes. A room on another server reached over plain http would hand
  its key to a page anyone on the network could rewrite, so Join opens http
  links only to an onion address or to this machine, and reads a link pasted
  without its scheme as https. Join and Create also check every address
  once more just before the page moves: a path on this server, or a room
  elsewhere that passes the same rules, and never `javascript:` or `data:`.
- **A room's key no longer sits in the address bar, or in browser history.**
  The key is the part of the link after `#`. It never reached the server, but
  it stayed in the address bar for as long as the room was open, and browsers
  write the full address into their history, which, with sync on, leaves the
  device. A room created on the front page, or joined by pasting its link
  into Join, now gets the key in memory and never shows it in the address. A
  room opened from a clicked link has it removed as the page starts; the
  browser may still have recorded the address it was opened with, which no
  page can reach, so people at risk should paste links into Join. Copy link
  builds the full link from memory.
- **The server remembered every visitor's address until it restarted.**
  Nothing was logged or written to disk, but the rate-limit tables held each
  client's IP address in plain text and dropped entries only once a table
  reached 100,000, which a server this size never does. So its memory held a
  list of everyone who had used it since boot. The tables now hold a keyed
  pseudonym instead (HMAC under a key drawn at startup and never written), and
  every minute they drop each entry that no longer limits anything, so a visit
  is remembered for about one limiter window, at most an hour, after it
  ends. Whoever captures the running process still holds the key and could
  test a suspected address; that is the floor for any server that rate-limits,
  and the reason to reach RÚNA over Tor if it matters.

- **Passphrase rooms never actually used Argon2id.** The Content Security
  Policy allowed `script-src 'self'`, which also forbids compiling
  WebAssembly, and Argon2id runs as WebAssembly. Every browser refused it, the
  client fell back to PBKDF2 at 600,000 iterations without saying so, and the
  room went on telling the server it used Argon2id. The policy now adds
  `'wasm-unsafe-eval'`, which permits compiling WebAssembly and nothing else;
  `eval` stays forbidden. The fallback is gone: a browser that cannot run
  Argon2id is refused with an explanation instead of being quietly given a
  weaker key. No existing room was affected past the next restart, since
  rooms live only in memory. A taken room name is now reported as taken
  before any key is derived.
- **One caller could lock everyone out of a room.** Join attempts were limited
  per room, in one window shared by everybody, and every attempt counted, not
  only failures. Anyone who knew a named room's name could spend it and keep
  every real join failing, which looks exactly like a wrong passphrase. The
  limit is now per caller, and a successful join no longer spends two
  attempts.
- **A room's key-derivation settings could reveal that it existed.** The
  metadata endpoint answers identically for real and missing rooms, but echoed
  a real room's own parameters while a missing one got the defaults. Creation
  now accepts only the standard parameters, so the two cannot differ. No room
  made through the interface was affected.
- **Dependencies with published advisories are upgraded**: vitest 4, vite
  6.4.4, KaTeX 0.18. Every alert but one was in build and test tooling. The
  one in shipped code, KaTeX, was not exploitable here: RÚNA sets
  `trust: false` itself and sanitises KaTeX's output afterwards. Math renders
  byte-for-byte as before.

### Added

- **RÚNA as a Tor onion service.** `RUNA_ONION=1 ./scripts/deploy-oracle.sh`
  sets up tor on the box and gives RÚNA an onion address, so someone who
  opens it through Tor never gives the server an IP address, and their
  network sees only that they use Tor. The onion listener treats each Tor
  circuit as its own client and believes no forwarded-for header, so one
  visitor can neither forge a fresh allowance nor spend everyone else's; tor's
  proof-of-work defence makes circuits costly to open in bulk. Clearnet pages
  send `Onion-Location`, so Tor Browser offers the onion address by itself.
  The client allows plain `ws://` on a `.onion` page, where Tor already
  encrypts and authenticates the whole path. Caddy and other sites on the box
  are untouched.

- **A security level for each room.** Whoever creates it chooses *Everyday*,
  where a refresh keeps you in the room, or *Highest security*. For a private
  room, Highest means the key is never stored on anyone's device, not even for
  the open tab: a refresh forgets it, and coming back means pasting the link
  into Join. For a shared room, whose address is its name, Highest keeps the
  name out of the address bar and browser history and asks the browser not to
  save the passphrase; a shared room opened from Join takes its name as its
  address only once the room has said it is everyday. The choice is sealed in the room's encrypted configuration, so it
  covers everyone who opens the room and the server cannot tell which rooms
  made which. A configuration that is missing or will not open is treated as
  Highest, so a server cannot downgrade a room by stripping it.

- **Join a room from the front page.** Paste the link someone sent you, or type
  a shared room's name. It reads links with their `https://` lost, bare room
  ids, old `/n/` addresses and stray spaces, says what it found before opening
  anything, and warns when a private link has lost its key.
- **Rooms survive a server restart.** Rooms still live only in memory, and the
  server still writes nothing down. With `RUNA_RESTART_KEY` set, the countdown
  before a restart now ends by handing every member a signed ticket for their
  room. When the new process comes up, their pages present it, the room is
  recreated under its old link, and each page sends its copy back, so a
  redeploy costs nobody their document, and someone who joins afterwards sees
  everything written before it. The countdown says which of the two is about
  to happen. Both deploy scripts generate the key once into a root-only file.
- **A connection nobody is typing into is checked every 15 seconds.** One that
  died quietly used to show the room as connected, while everyone else's edits
  went nowhere, until the next keystroke. Each answer also carries who is in
  the room, so a list that missed a join or a leave is corrected.
- **A restart warns every open room first.** On SIGTERM, which is what
  `systemctl restart`, `docker stop` and both deploy scripts send, every open
  room sees a countdown with an Export button, and the server waits it out
  (`RUNA_SHUTDOWN_GRACE_SECS`, 60 s by default). With nobody connected it stops
  at once. Room creation during the countdown is refused with a reason.
- **A refused connection says why.** Past the per-address or server-wide
  connection limit the socket used to close silently and the page retried
  forever with nothing on screen. It now closes with `4007` or `4008` and the
  page says which. The per-address limit was 10, which one office or mobile
  carrier could reach; it is 64 now, and configurable with
  `RUNA_MAX_CONNS_PER_IP`.
- **Signed bills of materials.** The SBOMs published with each release are
  signed with cosign the same way as the binaries, so a replaced one no longer
  goes unnoticed. [`SECURITY.md`](docs/SECURITY.md#release-integrity) shows how
  to verify them.
- **Fuzz targets for the code that can lose something**: log compaction, the
  only server path that discards data, and the room-creation body. Both were
  confirmed able to fail by reintroducing a bug in each.

### Fixed

- **Integral and sum limits rendered flat.** `$\int_0^\infty$` came out as
  "∫ 0 ∞": KaTeX writes a sub- and superscript on one base as `<msubsup>`,
  which the sanitizer did not allow, so it dropped the element and kept its
  children. `\boxed`, `\cancel` and `\hphantom` were lost the same way. The
  three elements are allowed now, `\boxed` keeps its `notation` so it is not
  drawn as a long division, and colour (`\colorbox`) stays out as `\color`
  always has.

- **"No expiry" said a room dies when everyone leaves, or at a restart.**
  It ends when shredded, or after sitting empty with no edits for 12 hours,
  and a restart hands it over like any other room. The README had briefly
  dropped the option altogether.

- **Edits could be lost four ways**: typing while offline, typing into a
  connection that had died without the browser noticing, typing just as a
  reconnect completed, and resending a large history after an outage. An edit
  now stays queued until the server confirms it has stored it, and is sent
  again on the next connection. A connection that stops confirming for 10
  seconds is replaced, and a resend too big for one message is split.

- **A shredded room could stay open.** The server destroys its copy once every
  connected person has agreed, and that included anyone who opened the room
  during the vote, who never saw the request and so could never agree. Every
  voter's page wiped itself and showed the room as gone, while it stayed open
  to anyone with the link. Someone who arrives mid-vote no longer counts, just
  as the voters' own pages already did not count them; the server takes its
  own note of who was present as the request passes through, so nobody can
  shrink that list. An unfinished set of agreements now expires after half a
  minute rather than five, so a stray one cannot stall the next shred.
- **Another website could lock visitors out of their rooms.** Any page could
  have its visitors' browsers send bad joins to RÚNA, spending their address's
  guess limit until their real rooms answered "no such room". Requests from
  other sites are refused now.

- **The second Paste button in Firefox and Safari.** It was never a second
  menu. Monaco's Paste item reads the clipboard from script, and those
  browsers answer every such read with a Paste button of their own that has to
  be clicked as well: a permission prompt no page can turn off, so no Paste a
  page draws itself can ever take one click there. Right-click in those two
  now opens the browser's own menu instead, over an invisible stand-in holding
  your selection: Cut, Copy, Paste and Select All, each one click, carried out
  on the editor. Change All Occurrences and Command Palette stay on ⌘F2/Ctrl+F2
  and F1. Chromium keeps the editor's menu, whose Paste asks once per site.
- **Long sessions stopped compacting their history, and could fill up.** A
  snapshot has to say how much of the room's log it covers, and a client could
  only count the edits it had written itself. The longer-present member, who
  takes the snapshots, might mostly have been reading, and once its count fell
  below the last snapshot's, the server refused every snapshot after it. The
  log then grew until edits were refused. The server now tells each client the
  log position of every update, and snapshots cover exactly what the client
  holds.
- **A live room could be reported as gone.** The server allows 30 join
  attempts a minute from one address, to slow anyone guessing at a room's
  key, and it counted successful joins too. So the 31st connection in a minute
  from one office, school or mobile-carrier address, as happens when a whole
  team reconnects after a network blip or a restart, was refused with the same
  answer as a room that does not exist, and the page said the room was gone.
  Only failed attempts count now.
- **A member being outvoted could block a shred.** A cancel was accepted from
  anyone, for any request, so under Majority or Threshold one person could end
  every vote the moment it opened. Only the person who made a request can
  cancel it now; everyone else still rejects it by voting.
- **A restart ticket outlived the rejoin it was for.** It is dropped once the
  room is back, so a room shredded after a restart cannot be brought back by a
  second restart inside the ticket's ten minutes.
- **IPv6 visitors are limited by their /64**, the block one household or server
  is normally given, instead of by each of its 2^64 addresses.
- **Joining a room with text in it showed an empty preview** until somebody
  typed. The text arrived while the editor was being attached, before the
  preview was listening for it.

### Changed

- **Browser tests run in Chromium, Firefox and WebKit** in CI, not Chromium
  alone. Lost edits above were found this way.
- **Fuzzing runs on demand** (Actions → fuzz → Run workflow) instead of every
  Monday. The Monday schedule keeps the supply-chain scan.
- **The server crate's licence metadata says Apache-2.0.** It said MIT, the
  upstream Rustpad licence, while `LICENSE` has always been Apache-2.0; SBOMs
  read this field.
- Playwright 1.63.

## 0.4.0

### Added

- **Bold and italic from the keyboard.** Ctrl/Cmd+B and Ctrl/Cmd+I. These were
  never Monaco keybindings. They are commands VS Code supplies for markdown,
  not part of the standalone editor, so in a markdown editor the two shortcuts
  everybody already has in their fingers did nothing at all. They run the same
  actions as the toolbar buttons, so the two cannot disagree about what bold
  means.

### Changed

- **Sticky scroll is off.** Monaco enables it by default: it pins the header of
  the enclosing foldable block to the top of the editor, which is useful in
  code, where a block is a function. Markdown has no folding rules in the
  standalone editor, so Monaco folds by indentation instead, and in prose,
  indentation means a list, a fenced code block, or pasted terminal output,
  none of which contain what follows them. It pinned rows of dashes and
  ordinary sentences, and cost up to 90px of editor height. The README explains
  how to turn it back on, and how to keep it while bounding the cost.
- **The tombstone says "Gone. Reduced to atoms."** It previously read
  "ROOM", two long dashes, "· SHREDDED", two more long dashes and "UTC",
  where the dashes stood in for values no script ever supplied. The element
  was referenced nowhere, so every reader saw the placeholders themselves.
  They could not be filled either: the page is served with Clear-Site-Data
  and knows nothing about the room by design, and naming
  it on its own tombstone would write that address into a history just wiped
  for exactly that reason. It now says what is true, including the part the
  shred dialog says before you confirm: copies other people already made are
  not reachable from here.

### Fixed

- **The room is exactly as tall as the window.** The editor pane was a plain
  block holding the markdown ribbon and, beneath it, an editor sized at 100% of
  that same block, so the two came to a ribbon's height more than the window.
  The whole document scrolled: a second scrollbar beside the editor's own, and
  the status bar and ribbon sliding off the top as you scrolled. Reported as
  line numbers pinning themselves under the toolbar.
- **Right-click has a menu again.** Disabling Monaco's context menu to stop a
  doubling in Firefox and Safari removed the useful menu with it: on Monaco's
  rendered text the platform menu is a generic page menu with no Cut and no
  Copy, because the visible glyphs are divs and the real input is hidden.

### Known

- **A second context menu still appears in Firefox and Safari** alongside
  Monaco's, giving two Paste entries. Monaco calls preventDefault on the
  contextmenu event and measurement says it succeeds in all three engines, so
  whatever draws the second menu is not that event's default action. A second
  preventDefault of our own was tried and removed again: it changed nothing
  measurable, and shipping it would have been a placebo.

## 0.3.0

### Added

- **Export as Markdown.** The source exactly as typed, rather than what the
  preview made of it, so the file opens anywhere and comes back unchanged.
  The PDF is the export for reading; this is the export for keeping. The
  filename is a timestamp and carries no room identifier: a downloaded file
  outlives the room and lands where RÚNA has no reach, and naming it after
  the room would write that address into a downloads folder, a backup, and
  whatever syncs them.
- **Choose how much fits on a PDF page.** Compact, Normal or Large. The print
  stylesheet previously set page geometry but never a type size, so the PDF
  inherited the screen's typography and a 2,500-line document came out at
  sixty-odd pages with no recourse. Margins move with the type, because on A4
  the margins are a large share of the page and shrinking type alone buys far
  less than it appears to. Compact fits roughly twice as much per page as
  Large.
- **A divergent copy now repairs itself.** When copies disagree, the client
  asks the relay for the whole document, snapshot and full tail, instead of
  only reporting the problem. The warning appears when that did not work, and
  says so; it clears itself when the copies agree, and offers another attempt.
  Previously the only cure was reloading the page.

### Fixed

- **A shred request reached nobody after a reconnect.** Switching tabs and
  coming back left the previous connection's peer id in the roster for good,
  because the server's authoritative roster was merged into the client's
  rather than replacing it. Two reconnects meant four entries where two people
  were, so the vote asked three of four to approve, and because the roster's
  hash travels inside a signed shred request and every receiver re-derives it,
  an inflated roster hashed differently from everyone else's and every peer
  silently refused the request. A refusal to take part in a shred vote is also
  no longer discarded in silence.
- **The occupant count follows who is actually present.** It came from a
  join-time snapshot patched with the events a client happened to receive, so
  a missed departure over-counted for the rest of the session and four devices
  in one room could report four different numbers at the same moment.
- **A 24-hour room no longer accuses its own server of tampering.** The server
  reports the time remaining for an absolute expiry, which is necessarily less
  than the duration the room was created with, and the client compared the two
  directly, so every such room raised the tamper banner within a minute. A
  warning that is always on is worse than none. `JOIN_ACK` now carries how
  long the room has been alive so the two can be compared like with like, and
  a room that was legitimately extended is not flagged.

## 0.2.1

### Fixed

- **Line endings silently corrupted other peers' copies.** Monaco keeps one
  end-of-line sequence per document and rewrites inserted text to match it,
  while the shared document stores exactly what it is given. A client whose
  editor used CRLF, in practice Windows, drifted one character per newline
  from everyone else, so text landed in the wrong place on other machines, a
  deletion removed the wrong range, and lines appeared merged on one client
  and separate on the rest. This is the reason to prefer 0.2.1 over 0.2.0.
- **The "your copy differs" warning fired on identical documents.** It
  compared the local document against hashes peers had broadcast up to a
  heartbeat earlier, on every update, and never cleared once raised, so two
  byte-identical copies could both display it for the rest of a session.
- **Equations rendered flat.** `$E = mc^2$` came out as "E=mc2" because
  KaTeX's HTML output positions superscripts with inline styles that the
  sanitizer correctly strips. Maths is emitted as MathML now, which carries
  the structure in the markup, needs no stylesheet and ships no fonts.
- **Preview mode showed the editor**, and no toggle looked selected. The
  layout control is now three tabs, one press each, with the active one
  marked.
- **Toolbar buttons ignored the selection.** Heading wrote the literal words
  "## Heading" over what you had selected, the code fence produced an empty
  fence with the line's text welded to its closing delimiter, and the task
  list inserted the word "task". The emphasis buttons left the caret outside
  the markers when nothing was selected.
- **The selected layout tab was outlined on three sides**, because adjacent
  tabs shared an edge by deleting one border.
- **Tapping a line on iOS zoomed the page** and left the shred dialog cropped,
  because the editor's hidden input sat below the 16px threshold at which
  Safari zooms on focus.
- **The occupant count** no longer comes from a roster snapshot that drifts.

### Changed

- The renderer no longer permits SVG at all. Those allowances existed solely
  for KaTeX's HTML output, which is no longer produced.

## 0.2.0

First public release. Multi-arch container image, keyless Sigstore signatures
on the binaries and the image, CycloneDX bills of materials for both halves,
and a landing page that fits on one screen.

**Superseded.** 0.2.0 contains the line-ending fault described under 0.2.1: a
Windows client joining a room silently corrupted every other participant's
copy. Do not run it.
