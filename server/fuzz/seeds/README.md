# Fuzz seeds

Committed starting inputs. `fuzz/corpus/` is gitignored: it grows to tens of
megabytes and is machine-specific, so CI begins every scheduled run with an
empty corpus and has to rediscover the shape of a valid input from random
bytes.

For `frame_header` that is fine: the target accepts anything 32 bytes long with
the right two leading bytes, which a fuzzer finds in moments.

For `create_body` it is not. That target's input has to survive
`serde_json::from_slice::<CreateRoomBody>` before it reaches the validation
worth testing, and random bytes are not going to produce a nested JSON object
with the right field names. Without a seed the run spends its whole budget
failing to parse.

The CI job copies these into the corpus before running. They are valid bodies,
one per TTL kind, and exist to get the fuzzer past the parser, not to be
interesting in themselves.

`evict_commit` has a seed for the same reason: its input has to get through a
length-prefixed config and a vote count before the votes are read. The seed is
a well-formed two-vote commit with a short tail, in the layout that carries an
opening after the verifier.

The five targets added for 0.6.0 (`replay_step`, `room_budget`,
`purge_cohort`, `check_commit`, `restart_ticket`) read their input as a
sequence of small operations, and each has seeds that walk through the case it
exists for: a compaction in the middle of a replay, two addresses sharing a
room's budget, a purge acked by everyone, one put off by a departure and one
whose room a newer restart ticket replaced while it waited, a removal commit
and one that keeps the room's way in, and a ticket restored, replaced and
purged. Four more are the shapes the December 2026 audit found these targets
could not see: two acks 30 seconds apart around a member's reconnect, one ack
from the first member back after a restart, a link change by someone alone in
a room their ticket had just brought back, and approvals given before the
request they are used for. They are there so a run starts inside those paths instead of finding
them by chance.
