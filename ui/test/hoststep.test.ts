import { expect, test } from 'vitest';
import { isHostStep } from '../src/hoststep.js';

test.each([
  { file: '/var/lib/seed/code', command: 'sudo -u seed cat /var/lib/seed/code', shell: 'posix' },
  {
    file: 'C:\\ProgramData\\Seed\\code',
    command: "Get-Content -LiteralPath 'C:\\ProgramData\\Seed\\code'",
    shell: 'powershell-admin',
  },
])('accepts %j', (step) => {
  expect(isHostStep(step)).toBe(true);
});

test.each([
  null,
  'sudo cat /x',
  {},
  { file: '/x', command: 'sudo cat /x' },
  { file: '', command: 'sudo cat /x', shell: 'posix' },
  { file: '/x', command: '', shell: 'posix' },
  { file: '/x', command: 'sudo cat /x', shell: 'cmd' },
  { file: 1, command: 'sudo cat /x', shell: 'posix' },
])('refuses %j', (step) => {
  expect(isHostStep(step)).toBe(false);
});
