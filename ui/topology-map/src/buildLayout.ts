import { type EdgeLabelPlacement, placeLabels } from './labelPlacement.js';
import { createEdges, type LayoutMode, layoutNodes } from './layout.js';
import type { TopologyLink, TopologyNode } from './model.js';
import type { DeviceNode, LinkEdge } from './types.js';

export interface TopologyLayout {
  nodes: DeviceNode[];
  edges: LinkEdge[];
  placements: Map<string, EdgeLabelPlacement>;
  links: TopologyLink[];
}

/**
 * Positions, edges and label placement: everything that is expensive. It runs
 * in the layout worker, so it must stay free of React, React Flow and the DOM.
 */
export function buildLayout(
  nodes: TopologyNode[],
  links: TopologyLink[],
  mode: LayoutMode,
): TopologyLayout {
  const laidOut = layoutNodes(nodes, links, mode);
  const edges = createEdges(links);
  return { nodes: laidOut, edges, placements: placeLabels(laidOut, edges), links };
}
