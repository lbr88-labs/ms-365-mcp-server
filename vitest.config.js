import { defineConfig, configDefaults } from 'vitest/config';

export default defineConfig({
  test: {
    globals: true,
    exclude: [...configDefaults.exclude, 'guard/**', '.guard-test-*/**'],
    environment: 'node',
    setupFiles: ['./test/setup.ts'],
  },
});
