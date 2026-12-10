// SPDX-FileCopyrightText: 2026 Barret Nobel
// SPDX-License-Identifier: MIT

import tseslint from 'typescript-eslint';

export default tseslint.config(
  { ignores: ['.claude', 'dist', 'coverage', 'node_modules', 'examples/**/node_modules', '.oauth-wag'] },
  ...tseslint.configs.recommended,
  {
    rules: {
      '@typescript-eslint/no-unused-vars': ['error', { argsIgnorePattern: '^_' }],
      '@typescript-eslint/consistent-type-imports': 'error',
    },
  },
);
