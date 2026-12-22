// SPDX-FileCopyrightText: 2026 Barret Nobel
// SPDX-License-Identifier: MIT

export { createWagVerifier } from './verifier.js';
export { wagMetadata } from './metadata.js';
export { MemoryReplayStore } from './replay.js';
export { WagError } from './errors.js';
export type { WagErrorCode, OAuthErrorCode, WagActor, WagErrorContext } from './errors.js';
export {
  WAG_GRANT_TYPE,
  WAG_GRANT_PROFILE,
  WAG_TOKEN_TYPE,
  WAG_JWT_TYP,
  WAG_JWT_TYP_LEGACY,
  WAG_DRAFT,
} from './constants.js';
export type * from './types.js';
