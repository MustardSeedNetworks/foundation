/** Reads a value the test's own setup guarantees is there, naming it if not. */
export function required<T>(value: T | undefined | null, what = 'value'): T {
  if (value === undefined || value === null) {
    throw new Error(`expected ${what} to be present, got ${String(value)}`);
  }
  return value;
}
