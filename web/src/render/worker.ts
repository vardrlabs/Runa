/// The preview's render worker. Parsing markdown is quadratic for some
/// inputs (runs of emphasis delimiters, big tables, lazy block quotes, deep
/// lists), so a few tens of kilobytes written by one member used to freeze
/// every other member's tab for seconds or minutes. Here it costs a thread
/// the page can stop (`preview.ts`), and the page stays responsive.
///
/// Same origin, loaded as a module: CSP `worker-src 'self'` allows it, and
/// the `default` Trusted Types policy passes its URL (`trusted-types.ts`).
import { handleRenderRequest, type WorkerMessage } from "./protocol";

interface WorkerScope {
  postMessage(message: WorkerMessage): void;
  addEventListener(type: "message", listener: (e: MessageEvent) => void): void;
}

const scope = self as unknown as WorkerScope;

scope.addEventListener("message", (e) => {
  void handleRenderRequest(e.data).then((reply) => {
    if (reply) scope.postMessage(reply);
  });
});

scope.postMessage({ type: "ready" });
