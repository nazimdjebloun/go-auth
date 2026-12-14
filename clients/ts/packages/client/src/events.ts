/**
 * Reports an error thrown by app code (a listener or subscriber) without
 * letting it break the SDK or other listeners. Browsers and Node 20+ expose
 * `reportError`, which logs like an uncaught error but does not crash a Node
 * process; older runtimes fall back to `console.error`.
 */
export function reportListenerError(err: unknown): void {
  const report = (globalThis as { reportError?: (err: unknown) => void }).reportError;
  if (typeof report === "function") {
    try {
      report(err);
      return;
    } catch {
      // fall through to console
    }
  }
  console.error(err);
}

/** A minimal typed event emitter; listeners run synchronously in order and are isolated from each other. */
export class Emitter<Events extends object> {
  private readonly listeners = new Map<keyof Events, Set<(payload: never) => void>>();

  on<K extends keyof Events>(event: K, listener: (payload: Events[K]) => void): () => void {
    let set = this.listeners.get(event);
    if (!set) {
      set = new Set();
      this.listeners.set(event, set);
    }
    set.add(listener as (payload: never) => void);
    return () => this.off(event, listener);
  }

  off<K extends keyof Events>(event: K, listener: (payload: Events[K]) => void): void {
    this.listeners.get(event)?.delete(listener as (payload: never) => void);
  }

  emit<K extends keyof Events>(event: K, payload: Events[K]): void {
    const set = this.listeners.get(event);
    if (!set) return;
    for (const listener of [...set]) {
      try {
        (listener as (payload: Events[K]) => void)(payload);
      } catch (err) {
        reportListenerError(err);
      }
    }
  }

  clear(): void {
    this.listeners.clear();
  }
}
