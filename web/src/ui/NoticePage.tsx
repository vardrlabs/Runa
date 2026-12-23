import type { ReactNode } from "react";
import { Field } from "./Field";
import { Wordmark } from "./Wordmark";

/// The page around everything that is not the front page or a room: a room
/// that is gone, a link without its key, a passphrase to type.
export function NoticePage({ label, children }: { label?: ReactNode; children: ReactNode }) {
  return (
    <main className="landing notice">
      <Field />
      <h1 data-keep-clear>
        <Wordmark />
      </h1>
      {label && (
        <p className="micro-label tag" data-keep-clear>
          {label}
        </p>
      )}
      <div className="panel" data-keep-clear>
        {children}
      </div>
    </main>
  );
}
