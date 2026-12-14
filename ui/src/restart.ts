// Waiting out a restart the operator asked for (foundation pkg/reexec). The
// daemon answers the restart request with its startedAt, then shuts down
// gracefully and starts again; every session ends with it. The app polls the
// public /__version until startedAt differs, which is the restarted daemon,
// then sends the operator to sign in.

/** The startedAt a /__version response reports, or null when it has none. */
export async function startedAtFrom(response: Response): Promise<string | null> {
  if (!response.ok) return null;
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    return null;
  }
  if (typeof body !== 'object' || body === null) return null;
  const { startedAt } = body as Record<string, unknown>;
  return typeof startedAt === 'string' ? startedAt : null;
}

export interface WaitForRestartOptions {
  /** startedAt of the daemon that was asked to restart. */
  since: string;
  /** One GET of /__version through the product's fetch, honouring signal. */
  probe: (signal: AbortSignal) => Promise<Response>;
  /** Ends the wait; it then rejects with the signal's reason. */
  signal: AbortSignal;
  /** Pause between probes. */
  intervalMs?: number;
  /**
   * How long one probe may take: a connection to the process that just went
   * away must not hold the wait until the browser's own timeout.
   */
  probeTimeoutMs?: number;
}

/**
 * Resolves with the restarted daemon's startedAt. Mid-restart a refused
 * connection or an error status is the expected answer, so a failed probe is
 * retried, never reported.
 */
export async function waitForRestart({
  since,
  probe,
  signal,
  intervalMs = 1000,
  probeTimeoutMs = 2000,
}: WaitForRestartOptions): Promise<string> {
  for (;;) {
    signal.throwIfAborted();
    let startedAt: string | null = null;
    try {
      startedAt = await startedAtFrom(
        await probe(AbortSignal.any([signal, AbortSignal.timeout(probeTimeoutMs)])),
      );
    } catch {
      // Nothing answered yet.
    }
    signal.throwIfAborted();
    if (startedAt !== null && startedAt !== since) return startedAt;
    await pause(intervalMs, signal);
  }
}

function pause(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const done = () => {
      clearTimeout(timer);
      reject(signal.reason);
    };
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', done);
      resolve();
    }, ms);
    signal.addEventListener('abort', done, { once: true });
  });
}
