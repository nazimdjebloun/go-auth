/** What one tab tells the others about the session they share. */
export type CrossTabMessage = "signedIn" | "signedOut" | "userChanged" | "sessionChanged";

export interface CrossTabHandlers {
  /** Another tab signed out. */
  signedOut(): void;
  /** Another tab signed in (its session replaced this tab's). */
  signedIn(): void;
  /** Reloads the session after another tab changed it. */
  reload(): Promise<void>;
}

/**
 * Sign-in and sign-out sync between the tabs of one browser, over a
 * `BroadcastChannel` named after the client's context and backend. A burst
 * of messages shares one reload: a message arriving while one runs asks for
 * one more when it ends.
 */
export class CrossTab {
  private reloading: Promise<void> | null = null;
  private again = false;

  private constructor(
    private channel: BroadcastChannel | null,
    private readonly handlers: CrossTabHandlers,
  ) {
    if (channel) channel.onmessage = (event: MessageEvent<{ type?: string }>) => this.receive(event.data?.type);
  }

  /** Opens the channel; `undefined` where `BroadcastChannel` is missing or refused. */
  static open(name: string, handlers: CrossTabHandlers): CrossTab | undefined {
    if (typeof BroadcastChannel === "undefined") return undefined;
    try {
      return new CrossTab(new BroadcastChannel(name), handlers);
    } catch {
      return undefined;
    }
  }

  post(type: CrossTabMessage): void {
    try {
      this.channel?.postMessage({ type });
    } catch {
      // a closed channel is fine
    }
  }

  close(): void {
    this.channel?.close();
    this.channel = null;
  }

  private receive(type: string | undefined): void {
    if (type === "signedOut") {
      this.handlers.signedOut();
      return;
    }
    if (type === "signedIn") this.handlers.signedIn();
    if (type !== "signedIn" && type !== "userChanged" && type !== "sessionChanged") return;
    if (this.reloading) {
      this.again = true;
      return;
    }
    this.reloading = (async () => {
      do {
        this.again = false;
        await this.handlers.reload();
      } while (this.again && this.channel);
    })().finally(() => {
      this.reloading = null;
    });
  }
}
