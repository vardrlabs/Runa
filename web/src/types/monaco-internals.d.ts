// Monaco's internal modules that RÚNA reaches into. The package ships types
// for its public API only; these declare the few internal names used, at the
// shapes Monaco 0.52.2 has them. A Monaco upgrade that changes them fails the
// tests in `ui/editor-links.test.ts`.

declare module "monaco-editor/esm/vs/editor/standalone/browser/standaloneServices.js" {
  export const StandaloneServices: {
    get<T>(id: import("monaco-editor/esm/vs/platform/opener/common/opener.js").ServiceId<T>): T;
  };
}

declare module "monaco-editor/esm/vs/platform/opener/common/opener.js" {
  /// The parts of Monaco's `URI` a link opener reads.
  export interface OpenerUri {
    scheme: string;
    authority: string;
    path: string;
    query: string;
    fragment: string;
  }
  export interface Opener {
    open(target: string | OpenerUri, options?: unknown): Promise<boolean>;
  }
  export interface OpenerService {
    registerOpener(opener: Opener): { dispose(): void };
    open(target: string | OpenerUri, options?: unknown): Promise<boolean>;
  }
  export interface ServiceId<T> {
    readonly type?: T;
  }
  export const IOpenerService: ServiceId<OpenerService>;
}

declare module "monaco-editor/esm/vs/editor/common/languages/linkComputer.js" {
  export function computeLinks(model: {
    getLineCount(): number;
    getLineContent(lineNumber: number): string;
  }): Array<{ url: string; range: unknown }>;
}

// For the tests only: how Monaco's link hover renders its "Follow link".
declare module "monaco-editor/esm/vs/base/common/htmlContent.js" {
  export class MarkdownString {
    constructor(value?: string, isTrusted?: boolean);
    appendLink(target: string, label: string, title?: string): MarkdownString;
    appendMarkdown(value: string): MarkdownString;
  }
}

declare module "monaco-editor/esm/vs/base/common/lifecycle.js" {
  export class DisposableStore {
    dispose(): void;
  }
}

declare module "monaco-editor/esm/vs/base/browser/markdownRenderer.js" {
  export function renderMarkdown(
    markdown: import("monaco-editor/esm/vs/base/common/htmlContent.js").MarkdownString,
    options: {
      actionHandler: {
        callback(href: string): void;
        disposables: import("monaco-editor/esm/vs/base/common/lifecycle.js").DisposableStore;
      };
    },
  ): { element: HTMLElement };
}

// For the tests only: Monaco's own undo stack, to see that nothing is in it.
declare module "monaco-editor/esm/vs/platform/undoRedo/common/undoRedo.js" {
  export const IUndoRedoService: import("monaco-editor/esm/vs/platform/opener/common/opener.js").ServiceId<{
    getElements(resource: import("monaco-editor").Uri): { past: unknown[]; future: unknown[] };
  }>;
}
declare module "monaco-editor/esm/vs/editor/browser/coreCommands.js" {}
