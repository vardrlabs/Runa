import { KdfUnavailableError } from "../crypto/kdf";
import { useCallback, useEffect, useRef, useState } from "react";
import Editor, { loader } from "@monaco-editor/react";
import * as monacoModule from "monaco-editor";
import type { editor as MonacoEditor } from "monaco-editor";
import { clipboardReadAsksEveryTime, openBrowserMenuOnRightClick } from "../ui/contextmenu";
import { silenceReadOnlyMessage } from "../ui/readonlymessage";
import { createLinkFollower, type LinkHost } from "../ui/follow-link";
import { routeEditorLinks } from "../ui/editor-links";

loader.config({ monaco: monacoModule });

/// Every link a member wrote, in the preview or Cmd/Ctrl-clicked in the
/// editor, goes through the same rules (`ui/follow-link.ts`), and the room
/// tab never navigates because of one. One follower per page, so the question
/// about other sites is asked once per page, wherever the link was clicked.
const followLink = createLinkFollower();

function linkHost(): LinkHost {
  return {
    here: window.location.href,
    confirm: (message) => window.confirm(message),
    openNewTab: (url) => {
      window.open(url, "_blank", "noopener,noreferrer");
    },
  };
}

// Monaco opens a Cmd/Ctrl-clicked link itself, straight into a new window,
// without the question the preview asks. Routed through the follower it gets
// the same rules (`ui/editor-links.ts`). Routed once, when the first editor
// exists, so Monaco's services are not started before the editor is.
let editorLinksRouted = false;
function routeEditorLinksOnce(): void {
  if (editorLinksRouted) return;
  editorLinksRouted = true;
  routeEditorLinks(followLink, linkHost);
}

self.MonacoEnvironment = {
  getWorker() {
    return new Worker(new URL("monaco-editor/esm/vs/editor/editor.worker.js", import.meta.url), { type: "module" });
  },
};
import { Session, keyStatusText, reloadNoticeIsHighest, reloadNoticeText, type LadderPhase } from "../session";
import {
  deriveRoomKeys,
  parseFragment,
  passphraseMaterial,
} from "../keys-session";
import { Api, ApiError } from "../api";
import { PreviewRenderer, createPreviewWorker, type PreviewOutcome } from "../render/preview";
import { debounceWithCeiling, type Debouncer } from "../render/debounce";
import { type TemperState } from "../ui/temper";
import { QuorumDial, useAccent } from "../ui/dial";
import { ShredModal } from "../ui/ShredModal";
import type { ShredRequest } from "../shred/machine";
import { shredFailureText, shredRefusalText } from "../shred/refusals";
import { MissingKey } from "./MissingKey";
import { exportPdf, type ExportDensity } from "../export/paged";
import { exportMarkdown } from "../export/markdown";
import { TOOLBAR_ACTIONS, applyTool } from "../ui/toolbar";
import { useLineSync } from "../ui/linesync";
import { applyNamedSecurityLevel, applySecurityLevel, replaceRoomKey, shareLink } from "../keyhandoff";
import {
  EvictModal,
  EvictVotePrompt,
  ReRootNotice,
  evictInFlight,
  useDialogFocus,
  type EvictCandidate,
  type FocusFallback,
  type ReRootView,
} from "../ui/EvictModal";
import { useDialogKeys } from "../ui/dialogkeys";
import { changedOrGoneText, earlierMissingText, EVICT_COPY, evictCopy, evictStateText, ignoredText, rootOwedText } from "../evict/copy";
import { EMPTY_PROMPTS, MAX_ENDED_PROMPTS, promptAnswered, promptArrived, shownPrompt, voteEnded, type PromptQueue } from "../evict/prompts";
import type { WayKind } from "../evict/reroot";
import type { SecurityLevel } from "../security-level";
import { plainWebSocketAllowed } from "../transport/origin";

const api = new Api("");

export interface RoomProps {
  roomIdHex?: string;
  name?: string;
  fragment?: string;
}

type Phase =
  | { kind: "passphrase" }
  | { kind: "connecting" }
  | { kind: "missing-key" }
  | { kind: "auth-failed" }
  | { kind: "kdf-unavailable" }
  | { kind: "insecure-origin" }
  | { kind: "live"; session: Session; peerCount: number }
  | { kind: "purged" }
  | { kind: "unavailable" };

/// Why a live tab can no longer take part in its room (amendment K): the room
/// removed it, or changed its key without giving this tab the new one. Either
/// way what the tab holds stays on screen, read-only, to read, copy or export.
/// "changed-or-gone" is a tab that lost its connection during a vote and can't
/// tell whether it was left out or the room ended.
type Stranded = "removed" | "left-out" | "changed-or-gone";

let extNoticeShown = false;
let highestNoticeShown = false;

export function Room(props: RoomProps) {
  if (props.roomIdHex && props.fragment === undefined) {
    return <MissingKey />;
  }
  return <JoinableRoom {...props} />;
}

function JoinableRoom(props: RoomProps) {
  // A shared room is opened with a passphrase, and its words never mention a
  // link (amendment K).
  const wayKind: WayKind = props.name ? "pass" : "link";
  const words = evictCopy(wayKind);
  const [phase, setPhase] = useState<Phase>({ kind: props.name ? "passphrase" : "connecting" });
  const sessionRef = useRef<Session | null>(null);
  const [markdown, setMarkdown] = useState("");
  const [html, setHtml] = useState("");
  // Why the preview is showing an older render, if it is.
  const [previewStalled, setPreviewStalled] = useState<Exclude<PreviewOutcome, { kind: "rendered" }> | null>(null);
  const rendererRef = useRef<PreviewRenderer | null>(null);
  const previewDebounceRef = useRef<Debouncer<string> | null>(null);
  const [peerCount, setPeerCount] = useState(0);
  // What the status bar shows. Kept separate from peerCount, which is the
  // roster size and feeds the shred consensus bar.
  const [livePeerCount, setLivePeerCount] = useState(1);
  const [temper, setTemper] = useState<TemperState>("COLD");
  // What the session last said, under whatever a dialog shows meanwhile:
  // closing one used to say SECURE, connected or not.
  const sessionTemperRef = useRef<TemperState>("COLD");
  const [shredOpen, setShredOpen] = useState(false);
  const [shredPrompt, setShredPrompt] = useState<ShredRequest | null>(null);
  const [shredLabel, setShredLabel] = useState("IDLE");
  const [shredFailure, setShredFailure] = useState<string | null>(null);
  const [fingerprint, setFingerprint] = useState<string>("");
  const [mode, setMode] = useState<"split" | "editor" | "preview">("split");
  const [ladder, setLadder] = useState<LadderPhase>({ kind: "normal", remainingMs: 0 });
  /// The countdown has set the status, which goes back when it ends early.
  const ladderTemperRef = useRef(false);
  const [ttlMismatch, setTtlMismatch] = useState(false);
  // A highest-security room keeps its key in this tab's memory only, so a
  // refresh forgets it. Said once, so nobody refreshes and is locked out.
  const [highestNotice, setHighestNotice] = useState(false);
  // The level the room has said, for the reload notice's words; null until
  // its sealed config has been read (see reloadNoticeIsHighest).
  const [noticeLevel, setNoticeLevel] = useState<SecurityLevel | null>(null);
  const highestLevel = reloadNoticeIsHighest(noticeLevel, Boolean(props.name));
  const [historyPressure, setHistoryPressure] = useState<string | null>(null);
  const [reloadRequired, setReloadRequired] = useState(false);
  const [keyStatus, setKeyStatus] = useState<{ text: string; alarming: boolean } | null>(null);
  const [tally, setTally] = useState<{ approved: number; total: number; waitingOn?: string } | null>(null);
  const [diverged, setDiverged] = useState(false);
  // A restart the server has announced, as a deadline on this page's clock.
  const [restartAt, setRestartAt] = useState<number | null>(null);
  // Whether the server said the room will carry over to the new process.
  const [restartHandover, setRestartHandover] = useState(false);
  const [clock, setClock] = useState(() => performance.now());
  const [connRefused, setConnRefused] = useState<string | null>(null);
  // The server does not know this room, and the tab is asking again for a while.
  // While the server can't find the room: whether the text stays if it never does.
  const [awaitingRoom, setAwaitingRoom] = useState<"keeps" | "drops" | null>(null);
  const [evictOpen, setEvictOpen] = useState<null | { relink: boolean }>(null);
  const [evictCandidates, setEvictCandidates] = useState<EvictCandidate[]>([]);
  // Where this tab's own request stands, for the ask dialog.
  const [evictState, setEvictState] = useState<{ state: string; reason?: string }>({ state: "IDLE" });
  // Other people's requests waiting for an answer here, shown one at a time.
  const [evictPrompts, setEvictPrompts] = useState<PromptQueue>(EMPTY_PROMPTS);
  // The new way in, held only while its notice is open: Done sets this back
  // to null, which drops the page's last reference to the string.
  const [reRoot, setReRoot] = useState<ReRootView | null>(null);
  const [stranded, setStranded] = useState<Stranded | null>(null);
  // The room's way in changed, and the document is not saved under the new
  // one yet. The ref is what the closing warning reads: it has to be right
  // the moment the session says so, a wipe that leaves the page included.
  const [rootOwed, setRootOwed] = useState<"owed" | "too-large" | null>(null);
  const rootOwedRef = useRef(false);
  const [earlierMissing, setEarlierMissing] = useState(false);
  // The session's events are bound once, when it is created, so what they
  // need to know about the page is read from refs.
  const strandedRef = useRef<Stranded | null>(null);
  const reloadRequiredRef = useRef(false);
  const evictOpenRef = useRef(false);
  const shredOpenRef = useRef(false);
  // The requests this tab was asked about, so each one's ending can be said
  // when the ask dialog is not on screen. Bounded like the prompts' record.
  const evictAskedRef = useRef<Set<string>>(new Set());
  // Whether this tab's own request is out, the only one "Withdraw request"
  // withdraws, so its ending can be said when the dialog is not on screen.
  const evictMineRef = useRef(false);
  // Whether a commit just ended requests this tab asked or was asked about.
  // The notice for the new way in says so once, instead of one toast for
  // each of them.
  const evictOthersEndedRef = useRef(false);
  // The last state of this tab's own request, as the session's events see it.
  const evictStateRef = useRef("IDLE");
  // The room's key as it stands: the link it was opened with, until a
  // re-root replaces it (amendment K).
  const fragmentRef = useRef(props.fragment);
  // Whether a re-root has replaced it. The fingerprint then came with the
  // re-root's notice, and the keys the page was opened with give an old one.
  const movedRef = useRef(false);
  const levelRef = useRef<SecurityLevel>("highest");
  const restartAnnouncedRef = useRef(false);
  const [showExtNotice, setShowExtNotice] = useState(() => !extNoticeShown);
  const editorRef = useRef<MonacoEditor.IStandaloneCodeEditor | null>(null);
  const editorAdapterRef = useRef<{
    scrollTop(line: number): void;
    getTopVisibleLine(): number;
    lineHeightPx: number;
    onScroll(fn: () => void): () => void;
  } | null>(null);
  const previewPaneRef = useRef<HTMLDivElement | null>(null);
  const [steady, setSteady] = useState(false);
  // The button can be pressed once the room is live, which can happen before
  // Session.create returns. The ref lets the session pick up a press that
  // came before it existed.
  const steadyRef = useRef(false);
  const [awayNames, setAwayNames] = useState<string[]>([]);
  const [menuOpen, setMenuOpen] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const strandedExportRef = useRef<HTMLButtonElement | null>(null);
  // Below the panes breakpoint the split mode renders identically to
  // editor-only (the stylesheet hides the preview), so offering it there is
  // offering a control that does nothing observable.
  const [isNarrow, setIsNarrow] = useState(
    () =>
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia(NARROW_QUERY).matches,
  );

  useAccent(temper);

  useEffect(() => {
    shredOpenRef.current = shredOpen;
  }, [shredOpen]);

  // Closing the tab is worth a question only while it may be the last one
  // that can hand the document to people with the new link. The browser
  // chooses the words; the banner has the reason. The listener is there only
  // meanwhile, since one that is always there keeps some browsers from
  // bringing the page back from their history as it was.
  useEffect(() => {
    if (!rootOwed) return;
    const ask = (e: BeforeUnloadEvent) => {
      if (!rootOwedRef.current) return;
      e.preventDefault();
      e.returnValue = "";
    };
    window.addEventListener("beforeunload", ask);
    return () => window.removeEventListener("beforeunload", ask);
  }, [rootOwed]);

  useEffect(() => {
    if (restartAt === null) return;
    const id = setInterval(() => setClock(performance.now()), 500);
    return () => clearInterval(id);
  }, [restartAt]);

  // Presence expires on a timer rather than on an event, so it has to be
  // sampled: nobody sends a frame to say they have gone quiet.
  useEffect(() => {
    const t = setInterval(() => {
      setLivePeerCount(sessionRef.current?.livePeerCount ?? 1);
      setAwayNames(sessionRef.current?.awayPeers().map((p) => p.handle) ?? []);
    }, 2_000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia(NARROW_QUERY);
    const sync = () => setIsNarrow(mq.matches);
    sync();
    mq.addEventListener("change", sync);
    return () => mq.removeEventListener("change", sync);
  }, []);

  // An overflow menu that cannot be dismissed without choosing something is a
  // trap on a phone, where there is no Escape key in reach and the panel
  // covers the editor.
  useEffect(() => {
    if (!menuOpen) return;
    const onDown = (e: PointerEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) setMenuOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMenuOpen(false);
    };
    document.addEventListener("pointerdown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("pointerdown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [menuOpen]);

  useEffect(() => {
    let cancelled = false;
    const boot = async () => {
      if (props.name) return;
      try {
        const keys = parseFragment(props.fragment ?? "");
        if (!keys || !props.roomIdHex) {
          if (!cancelled) setPhase({ kind: "missing-key" });
          return;
        }
        await startSession({
          roomIdHex: props.roomIdHex,
          passMaterial: null,
          linkSecret: keys.linkSecret,
          roomSalt: keys.roomSalt,
        });
      } catch (e) {
        if (cancelled) return;
        // The browser refuses ws:// from a non-loopback page, so an operator
        // who has not put TLS in front gets a hard failure here. Saying
        // "wrong passphrase" sends them looking in entirely the wrong place.
        setPhase(
          e instanceof Error && e.message === "INSECURE_ORIGIN"
            ? { kind: "insecure-origin" }
            : { kind: "auth-failed" },
        );
      }
    };
    void boot();
    return () => {
      cancelled = true;
    };
  }, []);

  /// This tab can act on the room no longer: it was removed or left out, or
  /// the server will not take it until it is reloaded. The editor turns
  /// read-only rather than going away, so its text can still be selected,
  /// copied and exported; every dialog that would act on the room closes.
  ///
  /// A shred request this tab made is withdrawn the way closing the shred
  /// dialog withdraws it. A request to remove someone that is still being
  /// prepared is withdrawn by the dialog's own wrapper once it has gone out.
  const closeRoomActions = useCallback(() => {
    editorRef.current?.updateOptions({ readOnly: true });
    evictOpenRef.current = false;
    evictAskedRef.current.clear();
    evictMineRef.current = false;
    evictOthersEndedRef.current = false;
    setEvictOpen(null);
    setEvictPrompts(EMPTY_PROMPTS);
    if (shredOpenRef.current) {
      try {
        sessionRef.current?.cancelShred();
      } catch {
        // The dialog closes either way; the request then runs to its deadline.
      }
    }
    shredOpenRef.current = false;
    setShredOpen(false);
    setShredPrompt(null);
    setMenuOpen(false);
    // Nothing is sent from here any more, and typing has stopped.
    setHistoryPressure(null);
  }, []);

  /// The room removed this tab, or moved on without it.
  const strand = useCallback((why: Stranded) => {
    if (strandedRef.current === "removed") return;
    strandedRef.current = why;
    setStranded(why);
    closeRoomActions();
    if (why === "removed") setReRoot(null);
  }, [closeRoomActions]);

  const startSession = useCallback(
    async (args: {
      roomIdHex: string;
      passMaterial: Uint8Array | null;
      linkSecret: Uint8Array | null;
      roomSalt: Uint8Array;
    }) => {
      setPhase({ kind: "connecting" });
      const { authKey, contentKey, chainKey } = await deriveRoomKeys(
        args.passMaterial,
        args.linkSecret,
        args.roomSalt,
      );
      const wsInfo = websocketUrl(args.roomIdHex);
      const session = await Session.create(
        {
          url: wsInfo.url,
          roomIdHex: args.roomIdHex,
          authKey,
          contentKey,
          chainKey,
          wayKind: args.passMaterial ? "pass" : "link",
          insecureAllowed: plainWebSocketAllowed(window.location),
          restoreRoom: (ticket) => api.restoreRoom(ticket),
        },
        {
          onJoinAck: (_ack) => {
            setPhase((p) => (p.kind === "live" ? p : { kind: "live", session, peerCount }));
            void (async () => {
              try {
                const { fingerprintWords } = await import("../crypto/fingerprint");
                const { hkdfBits, INFO_FP } = await import("../crypto/keys");
                const secret = args.passMaterial ?? args.linkSecret;
                if (!secret || !args.roomSalt) return;
                const seed = await hkdfBits(secret, args.roomSalt, INFO_FP, 32);
                // Read after the awaits: a re-root may have landed meanwhile.
                if (!movedRef.current) setFingerprint(fingerprintWords(seed).join("-").toUpperCase());
              } catch { void 0; }
            })();
          },
          onPeersChanged: (n) => {
            setPeerCount(n);
            setLivePeerCount(sessionRef.current?.livePeerCount ?? 1);
            setAwayNames(sessionRef.current?.awayPeers().map((p) => p.handle) ?? []);
          },
          onTemper: (t) => {
            sessionTemperRef.current = t;
            setTemper(t);
          },
          onShredPrompt: (req) => {
            if (strandedRef.current || reloadRequiredRef.current) return;
            setShredFailure(null);
            setShredPrompt(req);
            setShredOpen(true);
            setTemper("ARMED");
          },
          onShredState: (s) => {
            setShredLabel(s);
            const ses = sessionRef.current;
            if (ses) setTally(ses.tallySummary());
          },
          onCountdown: (phase) => {
            setLadder(phase);
            const counting = phase.kind !== "normal" && phase.kind !== "none";
            if (ladderTemperRef.current && !counting) setTemper(sessionTemperRef.current);
            ladderTemperRef.current = counting;
            if (phase.kind === "burn") {
              editorRef.current?.updateOptions({ readOnly: true });
              setTemper("BURN");
            } else if (phase.kind === "armed") {
              setTemper("ARMED");
            } else if (phase.kind === "watch") {
              setTemper("WATCH");
            }
          },
          onTtlMismatch: () => setTtlMismatch(true),
          onSecurityLevel: (level) => {
            levelRef.current = level;
            if (props.name) applyNamedSecurityLevel(props.name, level);
            else if (props.roomIdHex && fragmentRef.current) applySecurityLevel(props.roomIdHex, fragmentRef.current, level);
            else return;
            setNoticeLevel(level);
            if (level === "highest" && !highestNoticeShown) setHighestNotice(true);
          },
          onShredRejected: (reason) => {
            // Say it out loud. A shred request that no peer will act on has to
            // be visible to somebody, or it looks exactly like a request that
            // was never sent.
            const text = shredRefusalText(reason);
            if (text) announce(text);
          },
          onShredFailed: (why) => {
            if (strandedRef.current || reloadRequiredRef.current) return;
            const text = shredFailureText(why);
            // An answer to someone else's request is said in passing. A shred
            // that everyone agreed to, or that this person asked for, is said
            // in the dialog, which stays until it has been read.
            if (why === "answer-not-sent" || why === "vote-over") {
              announce(text);
              setTemper(sessionTemperRef.current);
              return;
            }
            setShredPrompt(null);
            setShredLabel("IDLE");
            setShredFailure(text);
            setShredOpen(true);
          },
          onHistoryPressure: (m) => setHistoryPressure(m),
          onKeyStatus: (m, alarming) => setKeyStatus(m ? { text: m, alarming } : null),
          // Either way the session found out, this tab was left out of the
          // room's latest re-root.
          onLeftOut: (certain) => strand(certain ? "left-out" : "changed-or-gone"),
          onRootOwed: (state) => {
            rootOwedRef.current = state !== null;
            setRootOwed(state);
          },
          onEarlierMissing: (missing) => setEarlierMissing(missing),
          onDivergence: (d) => setDiverged(d && !reloadRequiredRef.current),
          onPurge: () => setPhase({ kind: "purged" }),
          // A tab that was removed or left out keeps its document on screen;
          // the room ending under it changes nothing it can do.
          onRoomUnavailable: () => {
            if (strandedRef.current) return;
            setPhase({ kind: "unavailable" });
          },
          onRoomAwaited: (waiting, keeps) => setAwaitingRoom(waiting ? (keeps ? "keeps" : "drops") : null),
          onServerRestart: (inSecs, handover) => {
            restartAnnouncedRef.current = true;
            setRestartHandover(handover);
            setClock(performance.now());
            setRestartAt(performance.now() + inSecs * 1000);
          },
          onRoomCarriedOver: () => {
            setRestartAt(null);
            // That restart is over: if the room ends later, it was not that.
            restartAnnouncedRef.current = false;
            announce("The server was updated, and this room carried over.");
          },
          onConnectionRefused: (message) => setConnRefused(message),
          onReloadRequired: () => {
            // Keep the editor and its text exactly where they are, so the
            // person can copy what they wrote. Nothing is wiped and the key is
            // kept; typing stops, since nothing typed can be sent, and so does
            // everything else that would ask the server for something. The
            // restart's "keep this tab open" goes too: it said the opposite
            // of the notice, right above it.
            reloadRequiredRef.current = true;
            closeRoomActions();
            setConnRefused(null);
            setRestartAt(null);
            setAwaitingRoom(null);
            setDiverged(false);
            // Nobody can hand this tab a key any more; an alarm still stands.
            setKeyStatus((k) => (k?.alarming ? k : null));
            setReloadRequired(true);
          },
          onEvictPrompt: (p) => {
            // The prompt is raised after VOTING, once the handles are worked
            // out, so the vote may already be over by the time it arrives:
            // the queue drops a prompt whose vote it saw end. A prompt never
            // closes the ask dialog; it waits behind it.
            if (strandedRef.current || reloadRequiredRef.current) return;
            const asked = evictAskedRef.current;
            asked.add(p.id);
            for (const id of asked) {
              if (asked.size <= MAX_ENDED_PROMPTS) break;
              asked.delete(id);
            }
            setEvictPrompts((q) => promptArrived(q, p));
          },
          // Raised once per state reached by each request, in whatever order
          // the vote takes: a proposer that gave up on its commit can still be
          // let in by a late echo, which arrives as onReRooted after FAILED.
          onEvictState: (state, reason, vote) => {
            const inFlight = evictInFlight(state);
            // This tab's own request, or a left-out tab with nothing open,
            // is what the ask dialog shows.
            if (!vote || vote.mine) {
              evictStateRef.current = state;
              setEvictState({ state, reason });
            }
            if (inFlight) return;
            if (vote && !vote.mine) setEvictPrompts((q) => voteEnded(q, vote.id));
            // The page is stranded by onLeftOut, which follows this; the
            // banner says what happened, so there is no toast as well.
            if (state === "FAILED" && reason === "left-out") {
              evictAskedRef.current.clear();
              evictMineRef.current = false;
              return;
            }
            const involved = vote ? (vote.mine ? evictMineRef.current : evictAskedRef.current.delete(vote.id)) : false;
            if (vote?.mine) evictMineRef.current = false;
            // A commit moved the room and ended this one. The notice for the
            // new way in follows in a moment and says it once for all of them.
            if (state === "FAILED" && reason === "root-moved") {
              if (involved) evictOthersEndedRef.current = true;
              return;
            }
            if (involved && !evictOpenRef.current) announce(evictStateText(state, reason, wayKind, vote?.mine));
          },
          onEvictIgnored: (reason) => announce(ignoredText(reason, wayKind)),
          onReRooted: (r) => {
            // A removed or left-out tab has stopped for good: no re-root lets
            // it back in.
            if (strandedRef.current) return;
            if (r.fragment && props.roomIdHex) {
              fragmentRef.current = r.fragment;
              replaceRoomKey(props.roomIdHex, r.fragment, levelRef.current);
            }
            movedRef.current = true;
            // Empty if it could not be worked out: none beats an old one.
            setFingerprint(r.fingerprint);
            shredOpenRef.current = false;
            setShredOpen(false);
            setShredPrompt(null);
            evictOpenRef.current = false;
            evictAskedRef.current.clear();
            evictMineRef.current = false;
            const othersEnded = evictOthersEndedRef.current;
            evictOthersEndedRef.current = false;
            setEvictOpen(null);
            setEvictPrompts(EMPTY_PROMPTS);
            evictStateRef.current = "IDLE";
            setEvictState({ state: "IDLE" });
            setReRoot({
              link: r.fragment && props.roomIdHex ? shareLink(props.roomIdHex, r.fragment) : null,
              passphrase: r.passphrase,
              fingerprint: r.fingerprint,
              removed: r.removed,
              removedAbsent: r.removedAbsent,
              othersEnded,
            });
          },
          onRemoved: () => strand("removed"),
        },
      );
      sessionRef.current = session;
      if (steadyRef.current) session.setSteadyTraffic(true);
      // Was previously called on `sessionRef.current` before it was assigned,
      // so the plain-ws warning could never fire.
      session.setInsecure(wsInfo.insecure);
    },
    [],
  );

  useEffect(() => {
    return () => {
      sessionRef.current?.destroySession();
    };
  }, []);

  // Named rooms show the passphrase gate immediately and check existence in
  // parallel, so a live room is never delayed by the round trip while a
  // shredded one stops asking for a key it has no use for.
  useEffect(() => {
    const name = props.name;
    if (!name) return;
    let cancelled = false;
    void (async () => {
      const resolved = await api.resolveName(name).catch(() => null);
      if (cancelled || !resolved) return;
      if (!resolved.found) setPhase((p) => (p.kind === "passphrase" ? { kind: "unavailable" } : p));
    })();
    return () => {
      cancelled = true;
    };
  }, [props.name]);

  // The preview renders in a worker with a time budget (render/preview.ts).
  // On the page's thread, a few tens of kilobytes of hostile markdown froze
  // every member's tab for seconds, on every edit, and again on every join.
  useEffect(() => {
    const renderer = new PreviewRenderer(createPreviewWorker, (outcome) => {
      if (outcome.kind === "rendered") {
        setHtml(outcome.html);
        setPreviewStalled(null);
      } else {
        // The last good render stays on screen, with a note saying why.
        setPreviewStalled(outcome);
      }
    });
    rendererRef.current = renderer;
    // It asks for a render 150 ms after edits pause, and at least once a
    // second while they don't: a plain pause never ended while someone kept
    // typing, and the preview stayed behind for as long as they did
    // (render/debounce.ts).
    // A second is far above an honest render (tens of milliseconds) and below
    // the 1.5 s budget, and renders run one at a time with only the newest
    // text waiting, so this never queues work in the worker.
    const debouncer = debounceWithCeiling(150, 1000, (text: string) => renderer.render(text));
    previewDebounceRef.current = debouncer;
    return () => {
      debouncer.cancel();
      renderer.dispose();
      if (rendererRef.current === renderer) rendererRef.current = null;
      if (previewDebounceRef.current === debouncer) previewDebounceRef.current = null;
    };
  }, []);

  useEffect(() => {
    if (!markdown) {
      previewDebounceRef.current?.cancel();
      rendererRef.current?.render("");
      return;
    }
    previewDebounceRef.current?.push(markdown);
  }, [markdown]);

  // The PDF is drawn from the editor's text at the click, by the preview's
  // own worker (`exportPdf`), never from what the preview shows. The text is
  // read from the editor itself: `markdown` follows it a moment behind.
  const printPdf = (density: ExportDensity) =>
    exportPdf(density, editorRef.current?.getModel()?.getValue() ?? markdown, (source) =>
      rendererRef.current ? rendererRef.current.snapshot(source) : Promise.resolve({ kind: "failed" }),
    );

  const onEditorMount = useCallback(
    async (editor: MonacoEditor.IStandaloneCodeEditor) => {
      // Before anything can make it read-only: Monaco's own "Cannot edit"
      // message breaks the page's Trusted Types policy, and the banner or the
      // burn countdown already says why typing does nothing.
      silenceReadOnlyMessage(editor);
      routeEditorLinksOnce();
      const model = editor.getModel();
      if (!model || !sessionRef.current) return;
      editorRef.current = editor;
      const monacoMod = await import("monaco-editor");
      sessionRef.current.setWipeContext({
        editor,
        model,
        previewEl: previewPaneRef.current,
        stopPreviewWorker: () => rendererRef.current?.dispose(),
      });
      editorAdapterRef.current = {
        scrollTop: (line) => editor.setScrollTop(Math.max(0, (line - 1) * editor.getOption(monacoMod.editor.EditorOption.lineHeight))),
        getTopVisibleLine: () => {
          const range = editor.getVisibleRanges()[0];
          return range ? range.startLineNumber : 1;
        },
        lineHeightPx: editor.getOption(monacoMod.editor.EditorOption.lineHeight),
        onScroll: (fn) => {
          const d = editor.onDidScrollChange(fn);
          return () => d.dispose();
        },
      };
      await sessionRef.current.attachEditor(monacoMod, editor);
      // Firefox and Safari make any Paste the page draws take two clicks, so
      // there right-click opens the browser's own menu, whose Paste is one.
      // Touch screens keep Monaco's: their menu comes from a long press, not
      // a mouse button, and never reaches the stand-in.
      if (clipboardReadAsksEveryTime(navigator.userAgent) && !COARSE_POINTER) {
        const undo = openBrowserMenuOnRightClick(editor);
        editor.onDidDispose(undo);
      }


      // Ctrl/Cmd+B and Ctrl/Cmd+I do nothing in Monaco on their own: bold and
      // italic are editor commands VS Code supplies for markdown, not part of
      // the standalone editor. So in a markdown editor they simply failed,
      // which reads as broken rather than absent. Bound to the same actions
      // the toolbar buttons use, so the two can never disagree about what
      // bold means.
      for (const [id, label, key] of [
        ["runa.bold", "Bold", monacoMod.KeyCode.KeyB],
        ["runa.italic", "Italic", monacoMod.KeyCode.KeyI],
      ] as const) {
        const action = TOOLBAR_ACTIONS.find((a) => a.title === label);
        if (!action) continue;
        editor.addAction({
          id,
          label,
          keybindings: [monacoMod.KeyMod.CtrlCmd | key],
          run: (ed) => applyTool(ed as MonacoEditor.IStandaloneCodeEditor, action),
        });
      }
      // getValue() copies the whole buffer; doing it per keystroke made
      // typing cost O(document). One read per idle pause is enough for a
      // preview that is itself debounced.
      let readTimer: ReturnType<typeof setTimeout> | null = null;
      model.onDidChangeContent(() => {
        if (readTimer) return;
        readTimer = setTimeout(() => {
          readTimer = null;
          setMarkdown(model.getValue());
        }, 90);
      });
      // Whatever the room already held arrived while the editor was being
      // attached, before there was a listener to hear it. Without this read
      // someone joining a room with text in it saw an empty preview until
      // somebody typed.
      setMarkdown(model.getValue());
    },
    [],
  );

  /// Opens the dialog. Deliberately does NOT propose anything: this used to
  /// fire the request immediately, which set the state to VOTING before the
  /// modal had rendered, leaving the away-peer warning, which only appears
  /// while IDLE, permanently invisible.
  /// The dialog is a confirmation step, so it has to exist before the thing
  /// it confirms.
  const startShred = useCallback(() => {
    setAwayNames(sessionRef.current?.awayPeers().map((p) => p.handle) ?? []);
    setShredLabel("IDLE");
    setShredFailure(null);
    setShredOpen(true);
    setTemper("ARMED");
  }, []);

  /// The actual proposal, once someone has seen who is away and pressed
  /// Shred anyway.
  const confirmShred = useCallback(() => {
    setShredLabel("VOTING");
    setShredFailure(null);
    void sessionRef.current?.requestShred().catch(() => {});
  }, []);

  const extend = useCallback(() => {
    if (sessionRef.current?.extendExpiry(1800)) return;
    announce("This tab isn't connected right now, so the room was not extended. Try again once it is.");
  }, []);

  // Ctrl+\ still cycles, but over the modes that are actually distinguishable
  // at this width. Including split on a phone spent a press on a change nobody
  // could see: the first press appeared to do nothing at all.
  const cycleMode = useCallback(() => {
    setMode((m) => {
      if (isNarrow) return m === "preview" ? "editor" : "preview";
      return m === "split" ? "editor" : m === "editor" ? "preview" : "split";
    });
  }, [isNarrow]);

  useLineSync(editorAdapterRef, previewPaneRef);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key === "\\") {
        e.preventDefault();
        cycleMode();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [cycleMode]);

  const copyLink = useCallback(() => {
    // The address bar no longer holds the key, so the link is rebuilt from
    // the copy in memory. A shared room's address is the whole link: its
    // passphrase is never part of it.
    // A shared room's address is its name, which a highest-security room keeps
    // out of the address bar; its passphrase is never part of the link.
    const link =
      props.roomIdHex && fragmentRef.current
        ? shareLink(props.roomIdHex, fragmentRef.current)
        : props.name
          ? `${window.location.origin}/${props.name}`
          : window.location.href;
    void copyThenSay(
      link,
      props.name
        ? "Copied the room's address. Send the passphrase separately, never alongside it."
        : "Copied. The part after the # is the key. Send the whole thing.",
    );
  }, [props.roomIdHex, props.name]);

  // A vote prompt on screen or waiting never stops this: opening the ask
  // dialog puts every prompt aside until it closes. With this tab's own
  // request open, it opens again on where that request stands.
  const openEvict = useCallback(async (relink: boolean) => {
    setMenuOpen(false);
    if (strandedRef.current || reloadRequiredRef.current) return;
    const candidates = (await sessionRef.current?.evictCandidates()) ?? [];
    if (strandedRef.current || reloadRequiredRef.current) return;
    setEvictCandidates(candidates);
    // What an earlier vote ended in is old news; one still open is not.
    if (!evictInFlight(evictStateRef.current)) {
      evictStateRef.current = "IDLE";
      setEvictState({ state: "IDLE" });
    }
    evictOpenRef.current = true;
    setEvictOpen({ relink });
  }, []);

  const closeEvict = useCallback(() => {
    evictOpenRef.current = false;
    setEvictOpen(null);
  }, []);

  /// Where focus goes when a dialog closes and the control that opened it is
  /// no longer on screen: the narrow layout's folded menu, or, in a stranded
  /// tab whose room actions are gone, the banner's Export.
  const focusFallback = useCallback(
    (): HTMLElement | null =>
      [menuRef.current?.querySelector<HTMLElement>(".tool-menu-toggle") ?? null, strandedExportRef.current].find(
        (el) => el !== null && el.isConnected && el.getClientRects().length > 0,
      ) ?? null,
    [],
  );

  // The vote prompt on screen, if any: the oldest waiting, and none while the
  // ask dialog is open. Closing the dialog leaves this tab's own request
  // open, so a person who asked can still answer everyone else.
  const shown = shownPrompt(evictPrompts, evictOpen !== null);

  if (phase.kind === "missing-key") return <MissingKey />;

  if (phase.kind === "passphrase") {
    return (
      <>
        <PassphraseGate
        name={props.name!}
        onSubmit={async (passphrase) => {
          let resolved: Awaited<ReturnType<typeof api.resolveName>>;
          try {
            resolved = await api.resolveName(props.name!);
          } catch (e) {
            const code = e instanceof ApiError ? e.code : "";
            // Not a name any room can have.
            if (code === "NAME_INVALID") {
              setPhase({ kind: "auth-failed" });
              return;
            }
            // Nothing was learned about the passphrase or the room. An answer
            // that is not one (a 5xx, or a page in its place) is still one.
            if (code === "RATE_LIMITED") return NAME_LOOKUP_BUSY;
            return code !== "" || e instanceof SyntaxError ? NAME_LOOKUP_FAILED : NAME_LOOKUP_SILENT;
          }
          if (!resolved.found || !resolved.kdf || !resolved.room_id) {
            setPhase({ kind: "auth-failed" });
            return;
          }
          const roomSalt = b64ToBytes(resolved.kdf.salt);
          let derived: { material: Uint8Array | null };
          try {
            derived = await passphraseMaterial(passphrase, roomSalt);
          } catch (e) {
            if (e instanceof KdfUnavailableError) {
              setPhase({ kind: "kdf-unavailable" });
              return;
            }
            throw e;
          }
          if (!derived.material) return;
          const material = derived.material;
          await startSession({
            roomIdHex: resolved.room_id,
            passMaterial: material,
            linkSecret: null,
            roomSalt,
          });
        }}
        />
      </>
    );
  }

  if (phase.kind === "insecure-origin") {
    return (
      <main className="landing">
        <h1 className="mono">RÚNA</h1>
        <p className="micro-label tag">THIS PAGE IS NOT ON HTTPS</p>
        <div className="panel">
          <p>
            RÚNA will not open an unencrypted WebSocket from a page served over
            plain HTTP, so the editor cannot connect. This is a deployment
            problem, not a problem with your link.
          </p>
          <p style={{ marginBottom: 0 }}>
            Whoever runs this server needs to put HTTPS in front of it. See
            <code className="mono"> Deploying to the internet </code> in the
            README. <code className="mono">localhost</code> is exempt.
          </p>
        </div>
      </main>
    );
  }

  if (stranded === "removed" && phase.kind !== "live") {
    return (
      <main className="landing">
        <h1 className="mono">RÚNA</h1>
        <p className="micro-label tag">{EVICT_COPY.removedTitle}</p>
        <div className="panel">
          <p>{words.removedBody}</p>
          <p style={{ marginBottom: 0 }}>
            <a href="/">← New room</a>
          </p>
        </div>
      </main>
    );
  }

  if (phase.kind === "unavailable") {
    return (
      <main className="landing">
        <h1 className="mono">RÚNA</h1>
        <p className="micro-label tag">THIS ROOM IS GONE</p>
        <div className="panel">
          <p>
            {restartAnnouncedRef.current && restartHandover
              ? "The server restarted for an update, and this room could not be brought back to the new version. Rooms live only in memory, so there is no copy to recover, which is the point."
              : restartAnnouncedRef.current
              ? "The server restarted for an update, and this room ended with it. Rooms live only in memory, so there is no copy to recover, which is the point."
              : words.gone}
          </p>
          <p style={{ marginBottom: 0 }}>
            <a href="/">← New room</a>
          </p>
        </div>
      </main>
    );
  }

  if (phase.kind === "kdf-unavailable") {
    return (
      <main className="landing">
        <h1 className="mono">RÚNA</h1>
        <div className="panel">
          <p>
            This browser could not run Argon2, the key derivation that turns
            the passphrase into this room's key. Nothing weaker can open the
            room, so it has not tried.
          </p>
          <p>Try an up-to-date browser, or close other tabs to free memory.</p>
          <a href="/">← Back</a>
        </div>
      </main>
    );
  }

  if (phase.kind === "auth-failed") {
    return (
      <main className="landing">
        <h1 className="mono">RÚNA</h1>
        <div className="panel">
          <p>{words.authFailed}</p>
          <a href="/">← Back</a>
        </div>
      </main>
    );
  }

  if (phase.kind === "purged") {
    return <Purged />;
  }

  if (phase.kind !== "live") {
    return (
      <main className="landing">
        <p className="micro-label">{phase.kind === "connecting" && !reloadRequired ? "CONNECTING…" : ""}</p>
        {connRefused && <p className="hint">{connRefused}</p>}
        {reloadRequired && (
          <p className="hint error-text" role="alert">
            {reloadNoticeText(highestLevel)}
          </p>
        )}
      </main>
    );
  }

  const panesClass = mode === "split" ? "panes" : mode === "editor" ? "panes editor-only" : "panes preview-only";
  // On a narrow screen split *is* editor-only on screen, so that is the tab
  // that should read as active. Otherwise the highlight points at a mode the
  // reader cannot distinguish from the one they are looking at.
  const shownMode: ViewMode = isNarrow && mode === "split" ? "editor" : mode;

  // Nothing this tab asks of the room can reach the server.
  const cutOff = stranded !== null || reloadRequired;

  const showLadderBanner = ladder.kind === "watch" || ladder.kind === "armed" || ladder.kind === "burn";

  return (
    <div className="room-shell">
      {stranded && (
        <div className="banner" role="alert">
          <span>
            {stranded === "removed" && (
              <>
                <span className="micro-label">{EVICT_COPY.removedTitle}</span>{" "}
                {words.removedBody}{" "}
              </>
            )}
            {stranded === "left-out" && <>{evictStateText("FAILED", "left-out", wayKind)} </>}
            {stranded === "changed-or-gone" && <>{changedOrGoneText(wayKind)} </>}
            {STRANDED_KEEP}
          </span>
          <button ref={strandedExportRef} onClick={() => setExportOpen(true)}>
            Export
          </button>
        </div>
      )}
      {/* A stranded tab counts down only to an absolute deadline, which
          clears it like any other. */}
      {showLadderBanner && (
        <div className="banner" role="status">
          <span className="mono">
            {ladder.kind === "burn"
              ? `This room is being destroyed in ${formatCountdown(ladder.remainingMs)}.`
              : ladder.kind === "armed"
                ? `This room expires in ${Math.ceil(ladder.remainingMs / 1000)} seconds.`
                : `This room expires in ${formatCountdown(ladder.remainingMs)}.`}
          </span>
          {ladder.kind !== "burn" && (
            <>
              {!cutOff && <button onClick={extend}>Extend +30m</button>}
              <button onClick={() => void printPdf("normal")}>Export</button>
              {!cutOff && (
                <button className="danger" onClick={startShred}>
                  Shred now
                </button>
              )}
            </>
          )}
        </div>
      )}
      {diverged && (
        <div className="banner" role="alert">
          <span>
            Your copy still differs from other peers after trying to resync.
          </span>
          <button
            onClick={() => {
              if (!sessionRef.current?.resyncNow()) {
                announce("This tab isn't connected right now, so it could not ask for a full copy. Try again once it is.");
                return;
              }
              // Says what it did, not what it achieved: the server allows one
              // replay per connection and drops the rest silently, so a
              // request made during another replay simply does not happen.
              announce("Asked the room for a full copy.");
            }}
          >
            Resync
          </button>
          <button onClick={() => setDiverged(false)}>Dismiss</button>
        </div>
      )}
      {restartAt !== null && (
        <div className="banner" role="alert">
          <span className={restartHandover ? undefined : "error-text"}>
            {restartMessage(restartAt - clock, restartHandover)}
          </span>
          <button onClick={() => setExportOpen(true)}>Export</button>
        </div>
      )}
      {awaitingRoom && (
        <div className="banner" role="alert">
          <span>{awaitingRoom === "keeps" ? ROOM_AWAITED_KEEPS : ROOM_AWAITED}</span>
          <button onClick={() => setExportOpen(true)}>Export</button>
        </div>
      )}
      {connRefused && (
        <div className="banner" role="status">
          <span>{connRefused}</span>
        </div>
      )}
      {reloadRequired && (
        <div className="banner" role="alert">
          <span className="error-text">{reloadNoticeText(highestLevel)}</span>
        </div>
      )}
      {historyPressure && (
        <div className="banner" role="alert">
          <span className="error-text">{historyPressure}</span>
          <button onClick={() => setHistoryPressure(null)}>Dismiss</button>
        </div>
      )}
      {/* A stranded tab's banner already says it was left out, so that one
          status is not repeated. Every other status, the alarming ones
          above all, still shows. */}
      {keyStatus && !(stranded && keyStatus.text === keyStatusText(wayKind)["left-out"]) && (
        <div className="banner" role={keyStatus.alarming ? "alert" : "status"}>
          <span className={keyStatus.alarming ? "error-text" : undefined}>{keyStatus.text}</span>
        </div>
      )}
      {rootOwed && (
        <div className="banner" role="status">
          <span>{rootOwedText(rootOwed, wayKind)}</span>
          {rootOwed === "too-large" && <button onClick={() => setExportOpen(true)}>Export</button>}
        </div>
      )}
      {earlierMissing && !cutOff && (
        <div className="banner" role="status">
          <span>{earlierMissingText(wayKind)}</span>
        </div>
      )}
      {ttlMismatch && (
        <div className="banner" role="alert">
          <span>The server reports a different expiry than this room was created with.</span>
          <button onClick={() => setTtlMismatch(false)}>Dismiss</button>
        </div>
      )}
      {highestNotice && (
        <div className="banner" role="note">
          <span>
            {props.name
              ? "Highest security: this room's name stays out of the address bar and browser history, and the passphrase is never stored. Refreshing or closing the tab leaves the room. To come back, type its name into Join a room. If your browser offers to save the passphrase, decline."
              : "Highest security: this tab holds the key in memory only. Refreshing or closing it forgets the key. To come back, paste the link into Join a room. Copy link first if you need it."}
          </span>
          <button
            onClick={() => {
              highestNoticeShown = true;
              setHighestNotice(false);
            }}
          >
            Got it
          </button>
        </div>
      )}
      <div className="statusbar">
        <span className="accent-dot" aria-hidden="true" />
        <span className="micro-label" style={{ color: "var(--accent)" }}>
          {props.name ?? "ROOM"}
        </span>
        {fingerprint && (
          <>
            <span className="sep micro-label" aria-hidden="true" />
            <span className="micro-label mono" style={{ letterSpacing: "0.08em" }} title="Room fingerprint: compare it out of band">
              {fingerprint}
            </span>
          </>
        )}
        <span className="sep micro-label" aria-hidden="true" />
        <span className="micro-label" style={{ color: "var(--accent)" }}>{TEMBER_LABEL[temper]}</span>
        <span className="sep micro-label" aria-hidden="true" />
        <span className="sep micro-label" aria-hidden="true" />
        <span className="micro-label mono">
          {livePeerCount} {livePeerCount === 1 ? "PERSON" : "PEOPLE"}
        </span>
        {awayNames.length > 0 && (
          <span
            className="micro-label mono"
            style={{ color: "var(--text-faint)" }}
            title="Recently here, not connected now. A locked phone looks the same as a closed tab"
          >
            · {awayNames.length} AWAY
          </span>
        )}
        <span className="statusbar-spacer" style={{ flex: 1 }} />
        {ladder.kind !== "normal" && ladder.kind !== "none" && (
          <span className="micro-label mono" style={{ color: "var(--accent)" }}>
            {formatCountdown(ladder.remainingMs)}
          </span>
        )}
        {/* Wrapped so the actions can be given a row of their own on a phone.
            Left to plain flex-wrap they break at whatever point the room name
            happens to fill, which put Shred alone on a fourth row. */}
        <div className="statusbar-actions">
        <QuorumDial peers={[]} />
        {!stranded && <button onClick={copyLink}>Copy link</button>}
        {/* Layout, Steady, Export, Remove someone and Change link (Change
            passphrase in a shared room) fold behind ⋯ on a narrow screen.
            Copy link and Shred stay out because they are the two anyone
            reaches for under pressure, and burying Shred behind a menu would
            be the wrong thing to make slower. A tab that is cut off shows
            only Layout and Export here, and one that only needs a reload
            keeps Copy link, which its notice asks for. On a wide screen `display: contents` drops
            the wrapper entirely, so these lay out inline exactly as before and
            there is only ever one set of buttons to keep in sync. */}
        <div className={`tool-menu${menuOpen ? " is-open" : ""}`} ref={menuRef}>
          <button
            className="tool-menu-toggle"
            aria-expanded={menuOpen}
            aria-haspopup="menu"
            aria-label="More actions"
            onClick={() => setMenuOpen((o) => !o)}
          >
            ⋯
          </button>
          <div className="tool-menu-items">
            {/* Was a single button cycling split → editor → preview. Closing
                the preview and reopening it therefore cost two presses, and
                the control never said which mode was current. Every mode is
                now one press away and the active one is visible. */}
            <div className="mode-tabs" role="group" aria-label="Layout">
              {MODE_TABS.filter((t) => !(isNarrow && t.value === "split")).map((t) => (
                <button
                  key={t.value}
                  className="mode-tab"
                  aria-pressed={shownMode === t.value}
                  title={t.title}
                  onClick={() => {
                    setMenuOpen(false);
                    setMode(t.value);
                  }}
                >
                  {t.label}
                </button>
              ))}
            </div>
            {!cutOff && (
            <button
              aria-pressed={steady}
              title="Sends one padded frame every 400 ms, so your keystroke timing and cursor moves don't show on the network. The server, and anyone watching its replies to you, can still tell which ticks carried an edit, and a large paste still shows its size."
              onClick={() => {
                const next = !steady;
                steadyRef.current = next;
                setSteady(next);
                sessionRef.current?.setSteadyTraffic(next);
              }}
            >
              Steady
              {steady && <span className="toggle-dot" aria-hidden="true" />}
            </button>
            )}
            <button
              onClick={() => {
                setMenuOpen(false);
                setExportOpen(true);
              }}
            >
              Export
            </button>
            {!cutOff && (
              <>
                <button onClick={() => void openEvict(false)}>{EVICT_COPY.removeButton}</button>
                <button onClick={() => void openEvict(true)}>{words.relinkButton}</button>
              </>
            )}
          </div>
        </div>
        {!cutOff && (
          <button className="danger" onClick={startShred}>
            Shred
          </button>
        )}
        </div>
      </div>

      {showExtNotice && (
        <div className="banner" role="note">
          <span>Extensions can read this page. Use a clean profile for anything that matters.</span>
          <button
            onClick={() => {
              extNoticeShown = true;
              setShowExtNotice(false);
            }}
          >
            Dismiss
          </button>
        </div>
      )}
      <div className={panesClass}>
        <div className="pane-editor">
          <div className="row" style={{ padding: "4px 8px", borderBottom: "1px solid var(--hairline)", flexWrap: "wrap" }}>
            {TOOLBAR_ACTIONS.map((a) => (
              <button
                key={a.title}
                title={a.title}
                className="mono"
                style={{ padding: "2px 8px", fontSize: 12 }}
                disabled={cutOff}
                onClick={() => editorRef.current && applyTool(editorRef.current, a)}
              >
                {a.label}
              </button>
            ))}
          </div>
          <div
            spellCheck={false}
            autoCorrect="off"
            translate="no"
            data-gramm="false"
            // Takes what is left of the pane rather than all of it. With
            // height:100% the editor claimed the pane's full height and the
            // markdown ribbon above it added its own on top, so the room was
            // taller than the window by exactly one ribbon.
            style={{ flex: "1 1 auto", minHeight: 0, display: "flex", flexDirection: "column" }}
          >
            <Editor
              defaultLanguage="markdown"
              options={cutOff || ladder.kind === "burn" ? MONACO_READ_ONLY_OPTIONS : MONACO_OPTIONS}
              onMount={(editor) => void onEditorMount(editor)}
              theme="vs-dark"
            />
          </div>
        </div>
        <div
          className="pane-preview"
          ref={previewPaneRef}
          onClickCapture={(e) => {
            // Every link, not only those to other sites: a fragment or a path
            // on this server would otherwise move this tab (see follow-link).
            const anchor = e.target instanceof Element ? e.target.closest("a") : null;
            if (!anchor || !e.currentTarget.contains(anchor)) return;
            const href = anchor.getAttribute("href");
            if (href === null) return;
            if (!followLink(href, linkHost())) e.preventDefault();
          }}
        >
          {previewStalled && (
            <p className="hint" role="status">
              {stallText(previewStalled)}
              {previewStalled.kind === "not-started" && !previewStalled.retrying && (
                <>
                  {" "}
                  <button
                    onClick={() => {
                      // A fresh worker for the text in the editor now; an
                      // everyday reload would also work, but a
                      // highest-security room forgets its key on reload.
                      setPreviewStalled({ kind: "not-started", retrying: true });
                      rendererRef.current?.render(editorRef.current?.getModel()?.getValue() ?? markdown);
                    }}
                  >
                    Try again
                  </button>
                </>
              )}
            </p>
          )}
          <div
            className="preview-body"
            // Sanitised output only: the preview worker runs the whole of
            // pipeline.ts, rehype-sanitize included, before anything comes back.
            dangerouslySetInnerHTML={{ __html: html }}
          />
        </div>
      </div>

      <ShredModal
        // Not under someone else's question. Its Cancel button took the focus
        // there, and the next space of whoever was typing pressed it: the
        // answer they then gave to the question was no longer counted.
        open={shredOpen && !shredPrompt}
        awayNames={awayNames}
        peerCount={peerCount}
        peers={
          tally
            ? Array.from({ length: tally.total }, (_, i) => ({
                peerIdB64: String(i),
                approved: i < tally.approved,
                unreachable: !!tally.waitingOn && i === tally.total - 1 && shredLabel === "STALLED",
              }))
            : []
        }
        state={shredLabel}
        failure={shredFailure}
        returnFocus={focusFallback}
        onCancel={() => {
          shredOpenRef.current = false;
          setShredOpen(false);
          sessionRef.current?.cancelShred();
          setTemper(sessionTemperRef.current);
        }}
        onConfirm={confirmShred}
      />
      {evictOpen && (
        <EvictModal
          candidates={evictCandidates}
          relink={evictOpen.relink}
          wayKind={wayKind}
          state={evictState.state}
          stateReason={evictState.reason}
          returnFocus={focusFallback}
          onPropose={async (target, passphrase) => {
            const session = sessionRef.current;
            if (!session) return "not-joined";
            const code = await session.proposeEviction(target, passphrase);
            // The coordinator reports VOTING before the call returns, and
            // this tab has at most one request of its own open, so an open
            // vote of its own now is this one. In a room with nobody else to
            // agree it can already be over, and then there is nothing to
            // withdraw.
            if (code === null && evictInFlight(evictStateRef.current)) {
              // The dialog cannot be cancelled while this runs, but the page
              // can close it: the tab was stranded, or the room's way in
              // changed. A request nobody is watching any more is withdrawn.
              if (!evictOpenRef.current) {
                void session.cancelEviction().catch(() => undefined);
                return code;
              }
              evictMineRef.current = true;
            }
            return code;
          }}
          onClose={closeEvict}
          onWithdraw={() => {
            // Withdraws this tab's own request; a vote someone else opened
            // carries on. The dialog closes, and the request's ending is said.
            if (evictMineRef.current && evictInFlight(evictStateRef.current)) {
              void sessionRef.current?.cancelEviction().catch(() => undefined);
            }
            closeEvict();
          }}
        />
      )}
      {shown && (
        <EvictVotePrompt
          key={shown.id}
          by={shown.by}
          who={shown.who}
          absent={shown.absent === true}
          wayKind={wayKind}
          returnFocus={focusFallback}
          onDecide={(choice) => {
            setEvictPrompts((q) => promptAnswered(q, shown.id));
            void sessionRef.current?.respondToEviction(shown.id, choice);
          }}
          onAsk={(relink) => void openEvict(relink)}
        />
      )}
      {reRoot && (
        <ReRootNotice
          view={reRoot}
          wayKind={wayKind}
          owed={rootOwed}
          returnFocus={focusFallback}
          onCopy={(text) => {
            void copyThenSay(text, reRoot.link ? EVICT_COPY.copied : EVICT_COPY.copiedPassphrase);
          }}
          onDone={() => setReRoot(null)}
        />
      )}
      {exportOpen && (
        <ExportDialog
          returnFocus={focusFallback}
          onClose={() => setExportOpen(false)}
          onMarkdown={() => {
            setExportOpen(false);
            const source = editorRef.current?.getModel()?.getValue() ?? "";
            if (!exportMarkdown(source)) return;
            announce("Wrote an unencrypted copy to your downloads.");
          }}
          onPdf={(density) => {
            setExportOpen(false);
            void printPdf(density);
          }}
        />
      )}
      {shredPrompt && (
        <ShredVotePrompt
          // A new question starts anew, not with the focus left on Approve.
          key={shredPrompt.requestId}
          returnFocus={focusFallback}
          onDecide={(choice) => {
            const req = shredPrompt;
            setShredPrompt(null);
            setShredOpen(false);
            if (choice === "REJECT") setTemper(sessionTemperRef.current);
            void sessionRef.current?.respondToShred(req, choice);
          }}
        />
      )}
      <ToastRegion />
    </div>
  );
}

const TEMBER_LABEL: Partial<Record<TemperState, string>> = {
  COLD: "COLD",
  SECURE: "SECURE",
  WATCH: "WATCH",
  ARMED: "ARMED",
  BURN: "BURN",
};

function Purged() {
  useEffect(() => {
    window.location.replace("/gone.html");
  }, []);
  return null;
}

/// Why the preview is showing an older render, said in its pane.
function stallText(stall: Exclude<PreviewOutcome, { kind: "rendered" }>): string {
  switch (stall.kind) {
    case "too-complex":
      return "This document has become too complex to preview in time, so the preview shows the last version it could draw. Markdown export still works.";
    case "too-large":
      return "This document has become too large to preview, so the preview shows the last version it could draw. Markdown export still works.";
    case "not-started":
      return stall.retrying
        ? "The preview hasn't loaded yet, so it may be behind the editor. It's trying again on its own."
        : "The preview couldn't load, so it may be behind the editor. Markdown export still works.";
    case "failed":
      return "The preview couldn't draw this document, so it shows the last version it could draw. Markdown export still works.";
  }
}

/// Export offered PDF at one fixed size and nothing else, so a long document
/// became sixty-odd pages with no way to change it, and there was no way to
/// get the source back out at all.
///
/// A dialog rather than a nested dropdown: the toolbar's Export already lives
/// inside the overflow menu on a phone, and a menu inside a menu is miserable
/// to hit. It also leaves room to say what the sizes are for, which a row of
/// bare labels does not.
function ExportDialog({
  returnFocus,
  onClose,
  onMarkdown,
  onPdf,
}: {
  returnFocus?: FocusFallback;
  onClose(): void;
  onMarkdown(): void;
  onPdf(density: ExportDensity): void;
}) {
  // Focus goes to the dialog itself, not to a button: an Enter held down a
  // moment too long on the toolbar would press it.
  const ref = useRef<HTMLDivElement | null>(null);
  useDialogFocus(ref, returnFocus);
  useDialogKeys(ref, onClose);
  return (
    <div className="modal-backdrop" onPointerDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="modal" role="dialog" aria-modal="true" aria-labelledby="export-title" ref={ref} tabIndex={-1}>
        <h2 id="export-title" className="micro-label">EXPORT</h2>
        <p className="hint">
          Both write an unencrypted file to this computer. RÚNA cannot shred that copy.
        </p>
        <div className="export-choice">
          <button onClick={onMarkdown}>Markdown (.md)</button>
          <p className="hint">The source as written, so it opens anywhere and comes back unchanged.</p>
        </div>
        <div className="export-choice">
          <span className="micro-label">PDF</span>
          <div className="row">
            <button onClick={() => onPdf("compact")}>Compact</button>
            <button onClick={() => onPdf("normal")}>Normal</button>
            <button onClick={() => onPdf("roomy")}>Large</button>
          </div>
          <p className="hint">
            Compact fits roughly twice as much on a page as Large.
          </p>
        </div>
        <div className="row" style={{ justifyContent: "flex-end", marginTop: 12 }}>
          <button onClick={onClose}>Cancel</button>
        </div>
      </div>
    </div>
  );
}

function ShredVotePrompt({
  returnFocus,
  onDecide,
}: {
  returnFocus?: FocusFallback;
  onDecide(choice: "APPROVE" | "REJECT"): void;
}) {
  // It opens when someone else asks, which can be in the middle of a word, so
  // focus goes to the dialog itself: on a button, the next space would answer.
  const ref = useRef<HTMLDivElement | null>(null);
  useDialogFocus(ref, returnFocus);
  useDialogKeys(ref);
  return (
    <div className="modal-backdrop">
      <div className="modal" role="alertdialog" aria-modal="true" aria-labelledby="vote-title" aria-describedby="vote-desc" ref={ref} tabIndex={-1}>
        <h2 id="vote-title" className="micro-label">SHRED REQUESTED BY A PEER</h2>
        <p id="vote-desc">{LIMIT_COPY}</p>
        <div className="row" style={{ justifyContent: "flex-end", marginTop: 12 }}>
          <button onClick={() => onDecide("REJECT")}>Reject</button>
          <button className="danger" onClick={() => onDecide("APPROVE")}>Approve</button>
        </div>
      </div>
    </div>
  );
}

/// Said while a tab that was in this room waits for the server to know it
/// again (`Session.awaitRoom`). It cannot tell a restart from a room that
/// ended, so it promises nothing.
const ROOM_AWAITED =
  "The server can't find this room right now. If it has just restarted, someone else here may still bring the room back, so this tab keeps your text and goes on trying for about a minute. If the room doesn't come back, the text goes with it, so export it now if you need it.";

/// The same for a tab that keeps its text either way (`onLeftOut`).
const ROOM_AWAITED_KEEPS =
  "The server can't find this room right now. This tab lost its connection during a vote, so the way into the room may have changed, or the server may have just restarted. This tab keeps your text and goes on trying for about a minute.";

/// What a removed or left-out tab can still do with what it holds.
const STRANDED_KEEP =
  "This tab keeps what it already had, read-only, so you can still read it, copy it or export it.";

const LIMIT_COPY =
  "This destroys the shared copy and the keys. It cannot reach copies other people already made.";

/// Said when a shared room's passphrase was not tried.
const NAME_LOOKUP_SILENT = "The server did not answer, so the passphrase was not tried. Try again in a moment.";
const NAME_LOOKUP_FAILED = "The server could not look this room up, so the passphrase was not tried. Try again in a moment.";
const NAME_LOOKUP_BUSY =
  "The server has had too many requests from your network, so the passphrase was not tried. Try again in a minute.";

/// `onSubmit` resolves to a sentence when the passphrase was not tried.
function PassphraseGate({ name, onSubmit }: { name: string; onSubmit(p: string): Promise<string | void> }) {
  const [problem, setProblem] = useState<string | null>(null);
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  return (
    <main className="landing">
      <h1 className="mono">RÚNA</h1>
      <p className="micro-label tag">NAMED ROOM · {name.toUpperCase()}</p>
      <form
        className="panel"
        onSubmit={(e) => {
          e.preventDefault();
          if (busy) return;
          setBusy(true);
          setProblem(null);
          // Without the reset the button stays stuck on "Deriving keys…" for
          // any path that returns without replacing this component.
          void onSubmit(value)
            .then((said) => setProblem(said ?? null))
            .finally(() => setBusy(false));
        }}
      >
        <div className="field">
          <label className="micro-label" htmlFor="pp">PASSPHRASE</label>
          {/* Not a real autocomplete token: browsers fall back to "on" and
              may offer to remember a passphrase for an ephemeral room. */}
          <input id="pp" type="password" autoComplete="off" value={value} onChange={(e) => setValue(e.target.value)} />
        </div>
        <button disabled={busy}>{busy ? "Deriving keys…" : "Enter room"}</button>
        {problem && (
          <p className="error-text" role="alert">
            {problem}
          </p>
        )}
      </form>
    </main>
  );
}

let announcer: ((msg: string) => void) | null = null;
/// The restart warning, counting down. What it asks for depends on whether
/// the server hands rooms over to the next process: if it does, the thing
/// that keeps the room is keeping this tab open; if not, it is exporting.
function restartMessage(msLeft: number, handover: boolean): string {
  if (handover) {
    if (msLeft <= 0) return "The server is restarting now. Keep this tab open: your room comes back as soon as it does.";
    const total = Math.ceil(msLeft / 1000);
    const time = `${Math.floor(total / 60)}:${String(total % 60).padStart(2, "0")}`;
    return `This server restarts in ${time} to update. Keep this tab open and your room carries over to the new version. Export if you want your own copy.`;
  }
  // The tab still has the text, for about a minute (`ROOM_AWAITED`).
  if (msLeft <= 0) return "The server is restarting now, and this room ends with it. Export what you need from this tab now.";
  const total = Math.ceil(msLeft / 1000);
  const time = `${Math.floor(total / 60)}:${String(total % 60).padStart(2, "0")}`;
  return `This server restarts in ${time} to update. Rooms live only in memory, so this room and everything in it will be gone. Export your work now.`;
}

export function announce(msg: string): void {
  announcer?.(msg);
}

/// Puts `text` on the clipboard and says `done` once it is there. The browser
/// can refuse, and for a link that is only shown once, or a tab about to be
/// reloaded, "copied" would cost the person the room.
async function copyThenSay(text: string, done: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    announce("The browser did not let this page copy, so nothing is on the clipboard. Click in the page and try again.");
    return;
  }
  announce(done);
}

function ToastRegion() {
  const [toasts, setToasts] = useState<string[]>([]);
  useEffect(() => {
    announcer = (msg) => setToasts((t) => [...t, msg]);
    return () => {
      announcer = null;
    };
  }, []);
  useEffect(() => {
    if (!toasts.length) return;
    const id = setTimeout(() => setToasts((t) => t.slice(1)), 3500);
    return () => clearTimeout(id);
  }, [toasts]);
  return (
    <div className="toast-region" role="status" aria-live="polite">
      {toasts.map((t, i) => (
        <div key={i} className="toast">{t}</div>
      ))}
    </div>
  );
}

// iOS Safari zooms the page whenever focus lands on a control whose computed
// font-size is under 16px, and it does not undo that on blur. The shred
// dialog already moves focus to its Cancel button and the page stays zoomed
// regardless. A zoomed page then crops the dialog, which is position:fixed and
// so lays out against the layout viewport while the reader is looking at a
// smaller visual one. That was the reported symptom.
//
// The trigger is Monaco's hidden input, which computed to 12px. It cannot be
// reached from the stylesheet: Monaco writes the editor's font settings to
// that element as an inline style, which beats any rule short of !important,
// and fighting it there would leave Monaco's own measurements disagreeing with
// what is rendered. Setting the option instead keeps them in step.
//
// Keyed on pointer rather than width, because this is a property of touch
// input and not of how wide the window happens to be: a phone in landscape is
// past every width breakpoint here and still zooms. 16px is also simply easier
// to read on a phone than 12px.
//
// There is no supported way to reset page zoom once it has happened. The usual
// trick, swapping in a maximum-scale viewport, would take pinch-zoom away
// from everyone permanently to paper over one dialog, so removing the trigger
// is the whole fix.
const COARSE_POINTER =
  typeof window !== "undefined" &&
  typeof window.matchMedia === "function" &&
  window.matchMedia("(pointer: coarse)").matches;

export const TOUCH_FONT_SIZE = 16;

type ViewMode = "split" | "editor" | "preview";

const NARROW_QUERY = "(max-width: 1000px)";

const MODE_TABS: ReadonlyArray<{ value: ViewMode; label: string; title: string }> = [
  { value: "split", label: "Split", title: "Editor and preview side by side (Ctrl+\\)" },
  { value: "editor", label: "Editor", title: "Editor only (Ctrl+\\)" },
  { value: "preview", label: "Preview", title: "Preview only (Ctrl+\\)" },
];

export const MONACO_OPTIONS = {
  ...(COARSE_POINTER ? { fontSize: TOUCH_FONT_SIZE } : {}),
  // Said, not left to the default: updateOptions changes only what it is
  // given, so an editor made read-only by a countdown that then ended (someone
  // wrote, or extended the room) stayed read-only for good.
  readOnly: false,
  language: "markdown",
  wordWrap: "on",
  tabSize: 2,
  insertSpaces: true,
  renderWhitespace: "selection",
  minimap: { enabled: false },
  // Off. Monaco enables this by default and it pins the header of the
  // enclosing foldable block to the top of the editor.
  //
  // Markdown has no folding provider in the standalone editor, so Monaco falls
  // back to folding by indentation, which in prose means lists, fenced code
  // and pasted terminal output, none of which are containers for what follows
  // them. So it pinned arbitrary lines: a row of dashes, a sentence that
  // happened to precede an indented paragraph. It also costs real height,
  // measured at 90px in Chromium when blocks nest, out of an editor around
  // 560px tall.
  //
  // Markdown does have real headings. They are not what this uses.
  stickyScroll: { enabled: false },
  // Without this Monaco never observes container resizes, so its cached
  // dimensions go stale and pointer coordinates map to the wrong glyph:
  // drag-selection and touch-selection silently stop working while
  // keyboard selection (ctrl/cmd+A) still behaves.
  automaticLayout: true,
  // Monaco's own menu, kept. Right-click is worth having, and with this off the
  // platform menu on Monaco's rendered text is a generic page menu, with no Cut and no
  // Copy, because the visible glyphs are divs and the real input is hidden.
  //
  // In Firefox and Safari the right-click never reaches it, though. Its Paste
  // reads the clipboard from script, which those two answer with a Paste button
  // of their own that has to be clicked too: the "second Paste" reported from
  // both. There, right-click opens the browser's menu over a stand-in instead,
  // and its Paste is one click. See ui/contextmenu.ts.
  contextmenu: true,
  quickSuggestions: false,
  wordBasedSuggestions: "off",
  // Monaco otherwise asks about U+2028 and U+2029 in a browser dialog that
  // names no document and stops the page, in every member's tab, whoever
  // wrote them. They are ordinary characters here and stay as written.
  unusualLineTerminators: "off",
  "semanticHighlighting.enabled": false,
  accessibilitySupport: "auto",
  spellcheck: false,
} as const;

/// The same editor, for a tab the room has removed or moved on without: its
/// text can still be selected and copied, but not changed.
const MONACO_READ_ONLY_OPTIONS = { ...MONACO_OPTIONS, readOnly: true } as const;

function b64ToBytes(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function websocketUrl(roomIdHex: string): { url: string; insecure: boolean } {
  const proto = window.location.protocol === "https:" ? "wss://" : "ws://";
  if (proto === "ws://" && !plainWebSocketAllowed(window.location)) {
    throw new Error("INSECURE_ORIGIN");
  }
  return { url: `${proto}${window.location.host}/socket/${roomIdHex}`, insecure: proto === "ws://" };
}

function formatCountdown(ms: number): string {
  const total = Math.ceil(ms / 1000);
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const sec = total % 60;
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${pad(h)}:${pad(m)}:${pad(sec)}`;
}
