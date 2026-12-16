/**
 * The device-type vocabulary every topology surface draws from: one canonical
 * type per device, one colour per type.
 *
 * A device type reaches the map as a free string authored in YAML or learned
 * from a discovery protocol, so aliases are resolved on the way in by
 * `normalizeDeviceType` rather than by giving the maps extra keys. The maps
 * stay exhaustive over the union, and the compiler checks it.
 */

/**
 * Every type an author can write, in picker order. A product whose schema
 * carries its own copy of this list asserts in a test that the two agree.
 */
export const AUTHORED_DEVICE_TYPES = [
  'router',
  'switch',
  'layer3-switch',
  'ap',
  'access-point',
  'firewall',
  'server',
  'host',
  'workstation',
  'iot',
  'printer',
  'voip-phone',
] as const;

export type AuthoredDeviceType = (typeof AUTHORED_DEVICE_TYPES)[number];

/**
 * What the map draws for a device: the authored vocabulary plus the absent
 * case. `unknown` is not a value anyone can author.
 */
export type DeviceType = AuthoredDeviceType | 'unknown';

/**
 * Spellings that appear in authored YAML and in older configs, mapped to the
 * canonical type. Lookup is case-insensitive, so only distinct spellings
 * belong here.
 */
const deviceTypeAliases: Readonly<Record<string, AuthoredDeviceType>> = {
  // `ap` is a schema value in its own right: the schema accepts both
  // spellings for one device. Folding it here stops a filter offering two
  // identical "Access Point" entries.
  ap: 'access-point',
  // LLDP/CDP capability parsers accept these spellings, so the map does too.
  access_point: 'access-point',
  accesspoint: 'access-point',
  'wireless-ap': 'access-point',
  wireless_ap: 'access-point',
  phone: 'voip-phone',
  pc: 'workstation',
  client: 'workstation',
};

function isAuthoredDeviceType(value: string): value is AuthoredDeviceType {
  return (AUTHORED_DEVICE_TYPES as readonly string[]).includes(value);
}

/**
 * Resolves a device type as authored into one of the canonical types. An
 * unrecognised value becomes `unknown`: the map draws a question mark rather
 * than guessing at a device it has no mapping for.
 */
export function normalizeDeviceType(raw: string | undefined | null): DeviceType {
  if (!raw) {
    return 'unknown';
  }
  // Aliases resolve first: some of them, like `ap`, are themselves schema
  // values, so a membership check ahead of this would pass them through.
  const lowered = raw.toLowerCase();
  const alias = deviceTypeAliases[lowered];
  if (alias !== undefined) {
    return alias;
  }
  return isAuthoredDeviceType(lowered) ? lowered : 'unknown';
}

/** The colour of each device type, as a theme custom property. */
export const topologyDeviceColors: Readonly<Record<DeviceType, string>> = {
  router: 'var(--color-device-router)',
  switch: 'var(--color-device-switch)',
  'layer3-switch': 'var(--color-device-layer3-switch)',
  ap: 'var(--color-device-ap)',
  'access-point': 'var(--color-device-ap)',
  firewall: 'var(--color-device-firewall)',
  server: 'var(--color-device-server)',
  host: 'var(--color-device-host)',
  workstation: 'var(--color-device-workstation)',
  iot: 'var(--color-device-iot)',
  printer: 'var(--color-device-printer)',
  'voip-phone': 'var(--color-device-voip-phone)',
  unknown: 'var(--color-device-unknown)',
};

/** The colour (a theme custom property) for a device type as authored. */
export function getTopologyDeviceColor(type: string): string {
  return topologyDeviceColors[normalizeDeviceType(type)];
}
