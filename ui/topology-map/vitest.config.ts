import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    // Only the component tests need a DOM; the layout tests run in it too,
    // which costs little and keeps one environment.
    environment: 'jsdom',
  },
});
