import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'jsdom',
    setupFiles: ['test/strict-console.ts'],
    include: ['test/**/*.test.{ts,tsx}'],
  },
});
