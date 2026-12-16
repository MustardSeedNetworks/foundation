/**
 * The graph a product hands the map: devices and the links between them.
 *
 * These are the shapes the map reads, not any product's wire types. A
 * product's own API types satisfy them structurally, so it passes its
 * response straight in without a mapping layer.
 */

/** One device on the canvas: what the node draws and what the filters read. */
export interface TopologyNode {
  name: string;
  /** The device type as authored; `normalizeDeviceType` resolves it. */
  type: string;
  ips: string[];
  protocols: string[];
  /** The site the device belongs to, when the product groups by site. */
  site?: string;
}

/** One link between two devices, named by `TopologyNode.name`. */
export interface TopologyLink {
  source: string;
  target: string;
  label: string;
  /** True when the link was learned from LLDP/CDP/EDP/FDP rather than
   *  declared. Drawn dashed, so design and runtime stay distinguishable. */
  discovered?: boolean;
  /** "trunk" | "lag" | "". Trunks and LAGs take the trunk colour; empty falls
   *  through to the speed colour. */
  linkType?: string;
  sourceInterface?: string;
  targetInterface?: string;
  vlans?: number[];
  nativeVlan?: number;
  /** True when the link exposes only forwarding-database neighbors. */
  fdbOnly?: boolean;
  /** True when both endpoints declare the link. */
  reciprocal?: boolean;
  /** Speed in Mbps as a string ("100", "1000", "10000", ...). */
  speed?: string;
  duplex?: string;
  status?: string;
  /** Link utilization, 0–100. */
  utilizationPercent?: number;
}

/** A discovery-protocol neighbor: one device reporting another. */
export interface TopologyNeighbor {
  /** The discovery protocol, e.g. "LLDP". */
  protocol: string;
  localDevice: string;
  remoteDevice: string;
}
