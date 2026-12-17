import { expect, test } from 'vitest';
import { isRecoveryStatus, isSetupStatus } from '../src/firstrun.js';

const step = {
  file: '/var/lib/seed/setup/setup-code',
  command: 'sudo -u seed cat /x',
  shell: 'posix',
};

test.each([
  { needsSetup: false },
  {
    needsSetup: true,
    defaultUsername: 'admin',
    setupCodeStep: step,
    expiresAt: '2026-12-17T10:15:00Z',
  },
])('accepts setup status %j', (status) => {
  expect(isSetupStatus(status)).toBe(true);
});

test.each([
  null,
  {},
  { needsSetup: 'yes' },
  { needsSetup: true, defaultUsername: 1 },
  { needsSetup: true, setupCodeStep: { file: '/x' } },
  { needsSetup: true, expiresAt: 'soon' },
])('rejects setup status %j', (status) => {
  expect(isSetupStatus(status)).toBe(false);
});

test.each([
  { active: false, triggerStep: step },
  { active: true, triggerStep: step, tokenStep: step, expiresAt: '2026-12-17T10:15:00Z' },
])('accepts recovery status %j', (status) => {
  expect(isRecoveryStatus(status)).toBe(true);
});

test.each([
  null,
  { active: 'no' },
  { active: true, tokenStep: 'sudo cat /x' },
  { active: true, expiresAt: 42 },
])('rejects recovery status %j', (status) => {
  expect(isRecoveryStatus(status)).toBe(false);
});
