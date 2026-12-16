import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const NAME = '@mustardseednetworks/topology-map';
const TAG_PREFIX = 'topology-map-v';

function record(value: unknown): asserts value is Record<string, unknown> {
  assert(typeof value === 'object' && value !== null && !Array.isArray(value));
}

if (import.meta.main) {
  const tag = process.env.TOPOLOGY_MAP_RELEASE_TAG;
  assert(tag, 'TOPOLOGY_MAP_RELEASE_TAG is required');
  const metadata: unknown = JSON.parse(
    readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
  );
  validateRelease(tag, metadata);
}

export function validateRelease(tag: string, metadata: unknown): void {
  assert(
    tag.trim() === tag &&
      /^topology-map-v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/u.test(tag),
    'Expected a stable topology-map release tag',
  );
  record(metadata);
  assert(metadata.name === NAME, 'Unexpected package name');
  assert(metadata.version === tag.slice(TAG_PREFIX.length), 'Tag and package version differ');
  // Delivered only as a GitHub release asset. `private` makes npm refuse to
  // publish it anywhere, and no registry configuration may come back.
  assert(metadata.private === true, 'Package must stay private');
  assert(!('publishConfig' in metadata), 'Package must not configure a registry');
  record(metadata.repository);
  assert(
    metadata.repository.type === 'git' &&
      metadata.repository.url === 'https://github.com/MustardSeedNetworks/foundation.git' &&
      metadata.repository.directory === 'ui/topology-map',
    'Unexpected package repository',
  );
}
