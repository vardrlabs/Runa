import { NoticePage } from "../ui/NoticePage";

export function MissingKey() {
  return (
    <NoticePage label="THIS LINK IS MISSING ITS KEY">
      <p>
        If you refreshed a <strong>highest-security</strong> room, this is on purpose: those
        rooms keep their key only in the open tab, so nothing on this device remembers it.
        Paste the full link into <a href="/">Join a room</a> to go back in.
      </p>
      <p>
        Otherwise, ask whoever shared this room for the full link. The part after the{" "}
        <code className="mono">#</code> is the key. Chat apps and link unfurlers
        sometimes strip it, and retyping the address loses it entirely.
      </p>
      <p style={{ marginBottom: 0 }}>
        <a href="/">← Join a room, or start a new one</a>
      </p>
    </NoticePage>
  );
}
