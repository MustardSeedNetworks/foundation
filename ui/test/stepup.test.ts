import { describe, expect, test } from 'vitest';
import type { ApiError } from '../src/errors.js';
import {
  isStepUpGrant,
  isStepUpPasswordWrong,
  isStepUpRequired,
  STEP_UP_LIFETIME_MS,
} from '../src/stepup.js';

const HEADER = 'X-Product-Step-Up';

const denied = (field?: string): ApiError => ({
  code: 'permission_denied',
  message: 'denied',
  status: 403,
  ...(field === undefined ? {} : { field }),
});

describe('step-up refusals', () => {
  test('a refusal naming the header asks for the password', () => {
    expect(isStepUpRequired(denied(HEADER), HEADER)).toBe(true);
    expect(isStepUpPasswordWrong(denied(HEADER))).toBe(false);
  });

  test('a wrong password is its own refusal, never a sign-out', () => {
    expect(isStepUpPasswordWrong(denied('password'))).toBe(true);
    expect(isStepUpRequired(denied('password'), HEADER)).toBe(false);
  });

  test('other refusals are neither', () => {
    for (const err of [
      denied(),
      denied('X-Other-Header'),
      { code: 'unauthenticated', message: 'x', field: HEADER } satisfies ApiError,
      { code: 'invalid_input', message: 'x', field: 'password' } satisfies ApiError,
    ]) {
      expect(isStepUpRequired(err, HEADER)).toBe(false);
      expect(isStepUpPasswordWrong(err)).toBe(false);
    }
  });
});

describe('isStepUpGrant', () => {
  test('accepts a token with a parseable expiry', () => {
    expect(isStepUpGrant({ token: 'abc', expiresAt: '2026-12-14T10:00:00Z' })).toBe(true);
  });

  test.each([
    null,
    'abc',
    {},
    { token: '', expiresAt: '2026-12-14T10:00:00Z' },
    { token: 'abc' },
    { token: 'abc', expiresAt: 'soon' },
    { token: 1, expiresAt: '2026-12-14T10:00:00Z' },
  ])('refuses %j', (body) => {
    expect(isStepUpGrant(body)).toBe(false);
  });
});

test('the lifetime matches the server: five minutes', () => {
  expect(STEP_UP_LIFETIME_MS).toBe(5 * 60 * 1000);
});
