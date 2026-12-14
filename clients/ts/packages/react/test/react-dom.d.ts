// The two react-dom entry points the tests use. The package has no
// @types/react-dom dependency; add it and delete this file if more is needed.
declare module "react-dom/server" {
  import type { ReactNode } from "react";
  export function renderToString(node: ReactNode): string;
}

declare module "react-dom/client" {
  import type { ReactNode } from "react";
  export interface Root {
    render(node: ReactNode): void;
    unmount(): void;
  }
  export function hydrateRoot(container: Element, node: ReactNode, options?: { onRecoverableError?: (error: unknown) => void }): Root;
}
