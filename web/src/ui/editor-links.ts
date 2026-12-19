import { StandaloneServices } from "monaco-editor/esm/vs/editor/standalone/browser/standaloneServices.js";
import { IOpenerService } from "monaco-editor/esm/vs/platform/opener/common/opener.js";
import { editorLinkHref, type LinkFollower, type LinkHost } from "./follow-link";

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
/// A `Uri` still reaches here from Monaco's other callers (a link in a hover
/// message); it is written back as an address by `editorLinkHref`.
export function routeEditorLinks(follow: LinkFollower, host: () => LinkHost): { dispose(): void } {
  return StandaloneServices.get(IOpenerService).registerOpener({
    open: (target) => {
      const href = typeof target === "string" ? target : editorLinkHref(target);
      return Promise.resolve(href === null || !follow(href, host()));
    },
  });
}
