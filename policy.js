/** Shared lock policy used by the Host gate and its tests. */

export const MAX_FAILED_ATTEMPTS = 3
export const LOCK_DURATION_MS = 5 * 60 * 1000
export const MIN_PASSWORD_LENGTH = 8
export const MAX_PASSWORD_LENGTH = 256
export const SESSION_TTL_MS = 12 * 60 * 60 * 1000
export const MAX_RECOVERY_ANSWER_LENGTH = 256
export const DEFAULT_IDLE_TIMEOUT_MINUTES = 5
export const MIN_IDLE_TIMEOUT_MINUTES = 1
export const MAX_IDLE_TIMEOUT_MINUTES = 1440
export const RECOVERY_QUESTION_IDS = Object.freeze([
  'first-school',
  'favorite-book',
  'childhood-pet',
  'birth-city',
  'favorite-food',
])
