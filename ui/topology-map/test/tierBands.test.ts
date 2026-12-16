import { renderHook } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { NODE_WIDTH } from '../src/layout.js';
import { useTierBands } from '../src/tierBands.js';
import { BAND_MARGIN } from '../src/tiers.js';
import type { DeviceNode } from '../src/types.js';

const node = (id: string, x: number, y: number): DeviceNode => ({
  id,
  type: 'device',
  position: { x, y },
  data: { label: id, type: 'switch' },
});

const ranked = [node('core', 100, 0), node('dist', 300, 400), node('acc', 500, 800)];

describe('useTierBands', () => {
  it('draws bands under the hierarchical layout and spans every node', () => {
    const { result } = renderHook(() => useTierBands(ranked, 'hierarchical'));
    expect(result.current.tiers.map((t) => t.label)).toEqual(['Core', 'Distribution', 'Access']);
    expect(result.current.extent).toEqual({
      left: 100 - BAND_MARGIN,
      width: 500 + NODE_WIDTH + BAND_MARGIN - (100 - BAND_MARGIN),
    });
  });

  it('draws no bands under the grid layout, whose rows are not tiers', () => {
    const { result } = renderHook(() => useTierBands(ranked, 'grid'));
    expect(result.current.tiers).toEqual([]);
  });

  it('has no extent with no nodes', () => {
    const { result } = renderHook(() => useTierBands([], 'hierarchical'));
    expect(result.current.extent).toEqual({ left: 0, width: 0 });
  });
});
