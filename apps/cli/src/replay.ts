import { EngineError } from "@crashdummy/engine";
import type { ReplayFrame } from "@crashdummy/report";

export interface PlayerIO {
  stdout: (text: string) => void;
  sleep: (ms: number, signal?: AbortSignal) => Promise<void>;
  signal?: AbortSignal;
}

/**
 * Prints replay frames, waiting before each one. Ctrl-C stops the replay, not the program:
 * the scan already finished and its summary still prints. Returns false if it was stopped.
 */
export async function playReplay(frames: readonly ReplayFrame[], io: PlayerIO): Promise<boolean> {
  for (const frame of frames) {
    if (io.signal?.aborted) return stopped(io);
    try {
      await io.sleep(frame.delayMs, io.signal);
    } catch {
      return stopped(io);
    }
    io.stdout(`${frame.lines.join("\n")}\n`);
  }
  return true;
}

function stopped(io: PlayerIO): false {
  io.stdout("\n(replay stopped)\n");
  return false;
}

/** `--slowmo [factor]`: a positive number, at most 100x. */
export function parseSlowmoFactor(value: string): number {
  const factor = Number(value);
  if (!Number.isFinite(factor) || factor <= 0 || factor > 100) {
    throw new EngineError(
      "invalid-input",
      `--slowmo ${value}: expected a number between 0 and 100 (how many times slower than the real scan).`,
    );
  }
  return factor;
}
