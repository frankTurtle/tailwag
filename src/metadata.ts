// SPDX-FileCopyrightText: 2026 Barret Nobel
// SPDX-License-Identifier: MIT

import { WAG_GRANT_PROFILE, WAG_GRANT_TYPE } from './constants.js';

/**
 * Add the WAG entries to RFC 8414 authorization server metadata. Existing values are kept.
 */
export function wagMetadata<T extends Record<string, unknown>>(
  base: T,
): T & { grant_types_supported: string[]; authorization_grant_profiles_supported: string[] } {
  const add = (existing: unknown, value: string): string[] => {
    const list = Array.isArray(existing) ? existing.filter((v): v is string => typeof v === 'string') : [];
    return list.includes(value) ? list : [...list, value];
  };
  return {
    ...base,
    grant_types_supported: add(base['grant_types_supported'], WAG_GRANT_TYPE),
    authorization_grant_profiles_supported: add(base['authorization_grant_profiles_supported'], WAG_GRANT_PROFILE),
  };
}
