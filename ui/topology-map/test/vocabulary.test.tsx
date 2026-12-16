import { render } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { deviceTypeIcons, getTopologyDeviceIcon } from '../src/icons.js';
import {
  AUTHORED_DEVICE_TYPES,
  type DeviceType,
  getTopologyDeviceColor,
  normalizeDeviceType,
  topologyDeviceColors,
} from '../src/vocabulary.js';

const ALL_TYPES: readonly DeviceType[] = [...AUTHORED_DEVICE_TYPES, 'unknown'];

function pathOf(type: DeviceType): string | null {
  const Icon = deviceTypeIcons[type];
  const { container } = render(<Icon className="w-8" />);
  const svg = container.querySelector('svg');
  expect(svg?.getAttribute('aria-hidden')).toBe('true');
  expect(svg?.getAttribute('class')).toBe('w-8');
  return container.querySelector('path')?.getAttribute('d') ?? null;
}

describe('normalizeDeviceType', () => {
  it.each([
    ['ap', 'access-point'],
    ['Access_Point', 'access-point'],
    ['wireless-ap', 'access-point'],
    ['phone', 'voip-phone'],
    ['PC', 'workstation'],
    ['client', 'workstation'],
    ['Router', 'router'],
    ['layer3-switch', 'layer3-switch'],
    ['toaster', 'unknown'],
    ['', 'unknown'],
    [undefined, 'unknown'],
    [null, 'unknown'],
  ])('resolves %j to %s', (raw, want) => {
    expect(normalizeDeviceType(raw)).toBe(want);
  });

  it('passes every authored type through as itself, apart from the ap alias', () => {
    for (const type of AUTHORED_DEVICE_TYPES) {
      expect(normalizeDeviceType(type)).toBe(type === 'ap' ? 'access-point' : type);
    }
  });
});

describe('device colours and symbols', () => {
  it('colours a type as authored through its canonical type', () => {
    expect(getTopologyDeviceColor('access_point')).toBe(topologyDeviceColors['access-point']);
    expect(getTopologyDeviceColor('toaster')).toBe('var(--color-device-unknown)');
  });

  it('draws one inline symbol per canonical type, distinct across types', () => {
    const canonical = ALL_TYPES.filter((type) => type !== 'ap');
    const paths = canonical.map(pathOf);
    expect(paths.every((d) => d !== null && d.length > 0)).toBe(true);
    expect(new Set(paths).size).toBe(canonical.length);
  });

  it('gives an alias the symbol of its canonical type', () => {
    expect(getTopologyDeviceIcon('ap')).toBe(deviceTypeIcons['access-point']);
    expect(getTopologyDeviceIcon('nonsense')).toBe(deviceTypeIcons.unknown);
  });
});
