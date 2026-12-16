/**
 * The topology page's data pipeline, as pure steps: merge the link sources and
 * narrow to what the filters show. Laying the result out is `buildLayout`, which
 * runs in a worker.
 *
 * Each step takes only what it reads, so the page can memoise them separately.
 * They used to be one effect that also depended on the focused node and the
 * hovered edge, which re-ran dagre over the whole pack on every mouse move.
 */

import { pairKey } from './layout.js';
import type { TopologyLink, TopologyNeighbor, TopologyNode } from './model.js';
import { normalizeDeviceType } from './vocabulary.js';

/**
 * Trunk-port links from the config, plus a discovered link for every neighbour
 * pair they do not already cover.
 */
export function mergeLinks(
  topologyLinks: TopologyLink[],
  neighbors: TopologyNeighbor[],
): TopologyLink[] {
  const merged = [...topologyLinks];
  const covered = new Set(topologyLinks.map((l) => pairKey(l.source, l.target)));
  for (const neighbor of neighbors) {
    const key = pairKey(neighbor.localDevice, neighbor.remoteDevice);
    if (covered.has(key)) {
      continue;
    }
    covered.add(key);
    merged.push({
      source: neighbor.localDevice,
      target: neighbor.remoteDevice,
      label: `${neighbor.protocol} discovery`,
      discovered: true,
    });
  }
  return merged;
}

export interface TopologyFilter {
  hidden: ReadonlySet<string>;
  /** Empty means every type. */
  types: ReadonlySet<string>;
  /** Case-insensitive substring of the device name. */
  search: string;
  /** Show only this site's devices; null shows every site. */
  site: string | null;
}

/** Distinct sites in the pack, sorted. A one-site pack has nothing to group. */
export function sitesOf(nodes: TopologyNode[]): string[] {
  const sites = new Set<string>();
  for (const node of nodes) {
    if (node.site) {
      sites.add(node.site);
    }
  }
  return [...sites].sort((a, b) => a.localeCompare(b));
}

/** The devices the filters show, and the links with both ends among them. */
export function filterGraph(
  nodes: TopologyNode[],
  links: TopologyLink[],
  filter: TopologyFilter,
): { nodes: TopologyNode[]; links: TopologyLink[] } {
  const query = filter.search.trim().toLowerCase();
  const visible = nodes.filter(
    (node) =>
      !filter.hidden.has(node.name) &&
      (filter.types.size === 0 || filter.types.has(normalizeDeviceType(node.type))) &&
      (filter.site === null || node.site === filter.site) &&
      (!query || node.name.toLowerCase().includes(query)),
  );
  const names = new Set(visible.map((n) => n.name));
  return {
    nodes: visible,
    links: links.filter((l) => names.has(l.source) && names.has(l.target)),
  };
}

/** The node itself and every node linked to it. */
export function neighbourhood(links: TopologyLink[], focused: string): Set<string> {
  const adjacent = new Set([focused]);
  for (const link of links) {
    if (link.source === focused) {
      adjacent.add(link.target);
    } else if (link.target === focused) {
      adjacent.add(link.source);
    }
  }
  return adjacent;
}
