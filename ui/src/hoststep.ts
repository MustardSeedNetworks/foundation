// A step only an administrator on the daemon's host can take (foundation
// securedir.HostStep): reading the 0600 setup code or a recovery token, or
// creating the recovery trigger file. These stay terminal steps by design;
// the page shows the file, the exact command for the daemon's platform and
// where to run it, in the product's own words.

/** Where the command runs. */
export type HostShell = 'posix' | 'powershell-admin';

export interface HostStep {
  file: string;
  /** Exact command for the daemon's host, ready to copy. */
  command: string;
  /** 'posix': a terminal (the command carries its own sudo). 'powershell-admin': PowerShell run as administrator. */
  shell: HostShell;
}

/** Validates a host step from a setup or recovery status response. */
export function isHostStep(value: unknown): value is HostStep {
  if (typeof value !== 'object' || value === null) return false;
  const { file, command, shell } = value as Record<string, unknown>;
  return (
    typeof file === 'string' &&
    file !== '' &&
    typeof command === 'string' &&
    command !== '' &&
    (shell === 'posix' || shell === 'powershell-admin')
  );
}
