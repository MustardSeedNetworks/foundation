import type { TopologyLayout } from './buildLayout.js';
import type { LayoutMode } from './layout.js';
import type { TopologyLink, TopologyNode } from './model.js';

export interface LayoutRequest {
  id: number;
  nodes: TopologyNode[];
  links: TopologyLink[];
  mode: LayoutMode;
}

export interface LayoutReply {
  id: number;
  layout: TopologyLayout;
}
