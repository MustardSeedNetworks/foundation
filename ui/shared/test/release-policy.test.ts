// @vitest-environment node
import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';
import { validateRelease } from '../scripts/release-policy.js';

const metadata = {
  name: '@mustardseednetworks/ui-shared',
  version: '0.1.0',
  repository: {
    type: 'git',
    url: 'https://github.com/MustardSeedNetworks/foundation.git',
    directory: 'ui/shared',
  },
  private: true,
};

test('accepts the exact stable release and package identity', () => {
  expect(() => validateRelease('ui-shared-v0.1.0', metadata)).not.toThrow();
});

test.each([
  'v0.1.0',
  'auth-ui-v0.1.0',
  'ui-shared-v0.2.0',
  'ui-shared-v0.1.0-beta.1',
  'ui-shared-v01.1.0',
  'ui-shared-v0.1.0\n',
])('rejects mismatched or non-stable tag %j', (tag) => {
  expect(() => validateRelease(tag, metadata)).toThrow();
});

test.each([
  null,
  {},
  { ...metadata, private: false },
  { ...metadata, private: undefined },
  { ...metadata, name: '@mustardseednetworks/auth-ui' },
  { ...metadata, repository: { ...metadata.repository, directory: 'ui' } },
  {
    ...metadata,
    repository: { ...metadata.repository, url: 'https://github.com/other/foundation.git' },
  },
  { ...metadata, publishConfig: { access: 'public', registry: 'https://registry.npmjs.org/' } },
])('rejects metadata that could reach a registry or names another package %#', (value) => {
  expect(() => validateRelease('ui-shared-v0.1.0', value)).toThrow();
});

test('releases independently of the Go module and of auth-ui', () => {
  const config: unknown = JSON.parse(
    readFileSync(new URL('../../../.github/release-please-config.json', import.meta.url), 'utf8'),
  );
  expect(config).toMatchObject({
    packages: {
      '.': { 'release-type': 'go', 'include-component-in-tag': false, 'exclude-paths': ['ui'] },
      'ui/shared': {
        'release-type': 'node',
        component: 'ui-shared',
        'include-component-in-tag': true,
        'initial-version': '0.1.0',
      },
    },
  });
});
