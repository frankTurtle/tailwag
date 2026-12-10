// SPDX-FileCopyrightText: 2026 Barret Nobel
// SPDX-License-Identifier: MIT

import { defineConfig } from 'vitest/config';
import { fileURLToPath } from 'node:url';

const src = (p: string): string => fileURLToPath(new URL(`./src/${p}`, import.meta.url));

export default defineConfig({
  resolve: {
    alias: [
      { find: /^oauth-wag\/testing$/, replacement: src('testing/index.ts') },
      { find: /^oauth-wag\/hono$/, replacement: src('hono.ts') },
      { find: /^oauth-wag\/express$/, replacement: src('express.ts') },
      { find: /^oauth-wag$/, replacement: src('index.ts') },
    ],
  },
  test: {
    include: ['test/**/*.test.ts'],
    coverage: {
      provider: 'v8',
      reporter: ['text', 'lcov'],
      include: ['src/**/*.ts'],
      exclude: ['src/cli.ts', 'src/**/types.ts', 'src/index.ts', 'src/testing/**', 'src/hono.ts', 'src/express.ts'],
      thresholds: { lines: 95, statements: 95, functions: 95, branches: 90 },
    },
  },
});
