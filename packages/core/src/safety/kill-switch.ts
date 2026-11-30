export class ScanKilledError extends Error {
  override readonly name = "ScanKilledError";
  constructor(readonly reason: string) {
    super(`Scan stopped: ${reason}`);
  }
}

/**
 * Stops a scan. Every request checks it before it is sent, and its signal aborts in-flight
 * requests and sleeps. The CLI wires it to Ctrl-C; the worker will wire it to a database flag.
 */
export class KillSwitch {
  readonly #controller = new AbortController();
  #reason: string | undefined;

  /** Links external signals (e.g. a scan timeout) so that any of them kills the scan. */
  constructor(...linked: (AbortSignal | undefined)[]) {
    for (const signal of linked) {
      if (signal === undefined) continue;
      if (signal.aborted) this.kill(describe(signal.reason));
      else
        signal.addEventListener(
          "abort",
          () => {
            this.kill(describe(signal.reason));
          },
          { once: true },
        );
    }
  }

  get signal(): AbortSignal {
    return this.#controller.signal;
  }

  get killed(): boolean {
    return this.#reason !== undefined;
  }

  get reason(): string | undefined {
    return this.#reason;
  }

  kill(reason: string): void {
    if (this.#reason !== undefined) return;
    this.#reason = reason;
    this.#controller.abort(new ScanKilledError(reason));
  }

  throwIfKilled(): void {
    if (this.#reason !== undefined) throw new ScanKilledError(this.#reason);
  }
}

function describe(reason: unknown): string {
  if (reason instanceof Error) return reason.message;
  return typeof reason === "string" ? reason : "aborted";
}
