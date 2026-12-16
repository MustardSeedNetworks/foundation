// The framework-free core: the graph model, the device-type vocabulary, the
// layout and label placement. Safe to import from a Web Worker.
export { buildLayout, type TopologyLayout } from './buildLayout.js';
export { filterGraph, mergeLinks, neighbourhood, sitesOf, type TopologyFilter } from './graph.js';
export {
  decorateEdges,
  type EdgeLabelPlacement,
  IN_FOCUS_CLASS,
  placeLabels,
} from './labelPlacement.js';
export {
  createEdges,
  DEFAULT_LAYOUT_MODE,
  LAYOUT_MODES,
  type LayoutMode,
  layoutNodes,
  NODE_HEIGHT,
  NODE_WIDTH,
  pairKey,
  UTILIZATION_CRITICAL_COLOR,
  UTILIZATION_HIGH_COLOR,
} from './layout.js';
export type { LayoutReply, LayoutRequest } from './layoutMessages.js';
export type { TopologyLink, TopologyNeighbor, TopologyNode } from './model.js';
export { deriveTiers, type Tier, type TierExtent } from './tiers.js';
export type { DeviceNode, DeviceNodeData, LinkEdge, LinkEdgeData } from './types.js';
export { linkSpeedColors } from './types.js';
export {
  AUTHORED_DEVICE_TYPES,
  type AuthoredDeviceType,
  type DeviceType,
  getTopologyDeviceColor,
  normalizeDeviceType,
  topologyDeviceColors,
} from './vocabulary.js';
