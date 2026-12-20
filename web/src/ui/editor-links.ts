import { StandaloneServices } from "monaco-editor/esm/vs/editor/standalone/browser/standaloneServices.js";
import { IOpenerService } from "monaco-editor/esm/vs/platform/opener/common/opener.js";
import type { LinkFollower, LinkHost } from "./follow-link";

/// Sends every link Monaco would open (a Cmd/Ctrl-clicked link in the editor)
/// through the same follower as the preview, and returns true for every link
/// the follower handled, which stops Monaco's own openers: they would set
/// `location.href` for any scheme they do not open in a window.
///
/// Monaco's link detector hands its opener service the link as the text
/// written, a string. `monaco.editor.registerLinkOpener` parses that string
/// into a `Uri` before its callback runs, and `Uri` decodes every escape, so
/// `%2B`, `%26`, `%3D` and `%2F` came back as `+`, `&`, `=` and `/` and the
/// link opened somewhere else than written, and somewhere else than the same
/// link in the preview. Registered on the opener service itself, this gets
/// the string and gives it to the follower unchanged, as the preview gives it
/// the `href` written. Openers registered here run before Monaco's own.
///
/// The link hover's "Follow link" arrives as a string too, after Monaco's
/// markdown renderer has had it: backslash escapes are gone, so `a\_b` opens
/// as `a_b`, where a Cmd/Ctrl-click reads the backslash as a path separator.
/// Either way the follower asks about the address actually opened. A `Uri`
/// would come only from a link or definition provider, and RÚNA registers
/// none; it has already decoded every escape and can't be written back
/// exactly, so one opens nothing.
export function routeEditorLinks(follow: LinkFollower, host: () => LinkHost): { dispose(): void } {
  return StandaloneServices.get(IOpenerService).registerOpener({
    open: (target) => Promise.resolve(typeof target !== "string" || !follow(target, host())),
  });
}
