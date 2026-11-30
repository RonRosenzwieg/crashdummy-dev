import { describe, expect, it } from "vitest";
import { KillSwitch, ScanKilledError } from "./kill-switch.js";

describe("KillSwitch", () => {
  it("aborts its signal with a ScanKilledError and keeps the first reason", () => {
    const kill = new KillSwitch();
    kill.kill("Ctrl-C");
    kill.kill("second reason is ignored");
    expect(kill.killed).toBe(true);
    expect(kill.reason).toBe("Ctrl-C");
    expect(kill.signal.reason).toBeInstanceOf(ScanKilledError);
    expect(() => {
      kill.throwIfKilled();
    }).toThrow("Scan stopped: Ctrl-C");
  });

  it("is killed by any linked signal, including one that already fired", () => {
    const timeout = new AbortController();
    const kill = new KillSwitch(timeout.signal);
    expect(kill.killed).toBe(false);
    timeout.abort(new Error("scan timeout"));
    expect(kill.reason).toBe("scan timeout");

    expect(new KillSwitch(AbortSignal.abort("already")).reason).toBe("already");
  });
});
