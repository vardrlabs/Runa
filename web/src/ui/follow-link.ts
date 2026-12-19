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
///   - a fragment scrolls the preview, if it names something in it, and
///     never reaches the address;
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
  /// Scrolls to the element with this id inside the preview, if there is one.
  scrollToFragment(id: string): void;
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
      let id: string;
      try {
        id = decodeURIComponent(url.hash.slice(1));
      } catch {
        id = url.hash.slice(1);
      }
      if (id !== "") host.scrollToFragment(id);
      return false;
    }
    const message = `This link opens ${shownPath(url)} in a new tab, and this room stays open here.`;
    if (host.confirm(message)) host.openNewTab(url.href);
    return false;
  };
}
