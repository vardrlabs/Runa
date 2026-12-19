/// What a click on a link in the document does. The document is written by
/// every member of the room, so a link in it is something another member
/// chose, and the room tab itself must never be the thing it moves.
///
/// Before this, only links to other sites were stopped and confirmed. A link
/// to a fragment (`#k=...`) was a navigation within the page, which re-read
/// the route and could swap the room's key, and a link to a path on this
/// server (`/r/<another room>#k=...`) took the tab out of the room without a
/// word. Now every link goes through here:
///
///   - a fragment does nothing and never reaches the address. The sanitiser
///     allows no `id` in the preview, so there is nothing for one to point
///     at, footnote links included;
///   - a path on this server opens in a new tab, without an opener, after a
///     question that names the path (never the key after it);
///   - another site opens in a new tab, without an opener or a referrer,
///     after the question this page has always asked once;
///   - a mail link is left to the browser, as before;
///   - anything else does nothing. The sanitiser has already removed every
///     other scheme from the preview; this also covers the editor's own links.

export interface LinkHost {
  /// The page's own address, which relative links resolve against.
  here: string;
  confirm(message: string): boolean;
  /// Opens a new tab with no opener and no referrer.
  openNewTab(url: string): void;
}

export const LEAVING_RUNA = "This leaves RÚNA and tells that site you were here.";

const MAX_SHOWN_PATH = 80;

function shownPath(url: URL): string {
  const path = url.pathname + url.search;
  return path.length > MAX_SHOWN_PATH ? `${path.slice(0, MAX_SHOWN_PATH)}...` : path;
}

/// Returns true when the browser should follow the link itself (a mail link),
/// and false when it has been handled here and the click must be cancelled.
export type LinkFollower = (href: string, host: LinkHost) => boolean;

/// One per page: the question about other sites is asked once per page.
export function createLinkFollower(): LinkFollower {
  let externalConfirmed = false;
  return (href, host) => {
    let url: URL;
    let here: URL;
    try {
      here = new URL(host.here);
      // The URL parser strips leading and trailing spaces and controls, and
      // tabs and newlines inside, exactly as the browser's link does.
      url = new URL(href, here);
    } catch {
      return false;
    }
    if (url.protocol === "mailto:") return true;
    if (url.protocol !== "https:" && url.protocol !== "http:") return false;
    if (url.origin !== here.origin) {
      if (!externalConfirmed) {
        if (!host.confirm(LEAVING_RUNA)) return false;
        externalConfirmed = true;
      }
      host.openNewTab(url.href);
      return false;
    }
    // `url.hash` is empty for a bare `#`, which is still a fragment link.
    if (url.pathname === here.pathname && url.search === here.search && url.href.includes("#")) {
      return false;
    }
    const message = `This link opens ${shownPath(url)} in a new tab, and this room stays open here.`;
    if (host.confirm(message)) host.openNewTab(url.href);
    return false;
  };
}

/// The parts of a Monaco `Uri` that `editorLinkHref` reads.
export interface EditorLinkUri {
  scheme: string;
  authority: string;
  path: string;
  query: string;
  fragment: string;
}

/// The address of a link Monaco hands over as a `Uri`, as the follower takes
/// it. A Cmd/Ctrl-clicked link in the editor arrives as the text written and
/// never comes here (`editor-links.ts`); a `Uri` comes from Monaco's other
/// callers, such as a link in a hover message. A `Uri` has already decoded
/// every escape, so `%2B`, `%26`, `%3D` and `%2F` come back as the plain
/// characters: no rebuild from its parts can be exact, which is why the
/// editor's own links skip it.
///
/// Monaco's `Uri.toString()` percent-encodes every = and & in the query and
/// the fragment, so a search link lost its parameters and a room link's
/// `#k=...&s=...` reached the new tab as `#k%3D...`, which it cannot read.
/// Monaco's own opener uses `encodeURI(uri.toString(true))`, but that leaves
/// an escaped # or ? in the path as `%23` and then escapes the % again. This
/// builds the address from the decoded parts instead, escaping each once:
/// what `encodeURI` escapes, plus the # and ? that would otherwise end the
/// path or the query early. The authority is left as it is: the URL parser
/// reads it, and `encodeURI` would break an IPv6 host. Returns null for a
/// part `encodeURI` refuses (a lone surrogate): such a link opens nothing.
export function editorLinkHref(uri: EditorLinkUri): string | null {
  const escapeIn = (part: string, special: RegExp) =>
    encodeURI(part).replace(special, (c) => encodeURIComponent(c));
  try {
    let href = uri.scheme ? `${uri.scheme}:` : "";
    if (uri.authority) href += `//${uri.authority}`;
    href += escapeIn(uri.path, /[#?]/g);
    if (uri.query) href += `?${escapeIn(uri.query, /#/g)}`;
    if (uri.fragment) href += `#${encodeURI(uri.fragment)}`;
    return href;
  } catch {
    return null;
  }
}
