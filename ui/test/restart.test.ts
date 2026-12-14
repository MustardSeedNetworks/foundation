import { describe, expect, test } from 'vitest';
import { startedAtFrom, waitForRestart } from '../src/restart.js';

const version = (startedAt?: string, status = 200): Response =>
  new Response(JSON.stringify(startedAt === undefined ? {} : { startedAt }), { status });

describe('startedAtFrom', () => {
  test('reads startedAt from /__version', async () => {
    expect(await startedAtFrom(version('2026-12-14T10:00:00Z'))).toBe('2026-12-14T10:00:00Z');
  });

  test.each([
    ['a failed response', version('2026-12-14T10:00:00Z', 503)],
    ['no startedAt', version()],
    ['a non-string startedAt', new Response('{"startedAt":5}')],
    ['a body that is not JSON', new Response('<html>')],
    ['a JSON null', new Response('null')],
  ])('is null for %s', async (_name, response) => {
    expect(await startedAtFrom(response)).toBeNull();
  });
});

describe('waitForRestart', () => {
  test('resolves with the restarted daemon once startedAt changes', async () => {
    const answers: (() => Response)[] = [
      () => version('old'),
      () => {
        throw new TypeError('Failed to fetch');
      },
      () => version(undefined, 502),
      () => version('new'),
    ];
    let probes = 0;
    const next = await waitForRestart({
      since: 'old',
      probe: async () => {
        const answer = answers[probes];
        probes += 1;
        if (answer === undefined) throw new Error('probed too often');
        return answer();
      },
      signal: new AbortController().signal,
      intervalMs: 1,
    });
    expect(next).toBe('new');
    expect(probes).toBe(4);
  });

  test('gives each probe its own deadline', async () => {
    let probes = 0;
    const next = await waitForRestart({
      since: 'old',
      probe: (signal) => {
        probes += 1;
        if (probes > 1) return Promise.resolve(version('new'));
        return new Promise<Response>((_resolve, reject) => {
          signal.addEventListener('abort', () => reject(signal.reason));
        });
      },
      signal: new AbortController().signal,
      intervalMs: 1,
      probeTimeoutMs: 5,
    });
    expect(next).toBe('new');
  });

  test('stops when the caller aborts', async () => {
    const controller = new AbortController();
    const wait = waitForRestart({
      since: 'old',
      probe: async () => version('old'),
      signal: controller.signal,
      intervalMs: 1,
    });
    controller.abort();
    await expect(wait).rejects.toMatchObject({ name: 'AbortError' });
  });

  test('an abort during the pause between probes ends the wait at once', async () => {
    const controller = new AbortController();
    const wait = waitForRestart({
      since: 'old',
      probe: async () => {
        setTimeout(() => controller.abort(), 0);
        return version('old');
      },
      signal: controller.signal,
      intervalMs: 60_000,
    });
    await expect(wait).rejects.toMatchObject({ name: 'AbortError' });
  });

  test('an already aborted wait never probes', async () => {
    let probed = false;
    const wait = waitForRestart({
      since: 'old',
      probe: async () => {
        probed = true;
        return version('new');
      },
      signal: AbortSignal.abort(),
    });
    await expect(wait).rejects.toMatchObject({ name: 'AbortError' });
    expect(probed).toBe(false);
  });
});
