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
