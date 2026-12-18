import { createHash, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {
  DEFAULT_IDLE_TIMEOUT_MINUTES,
  LOCK_DURATION_MS,
  MAX_FAILED_ATTEMPTS,
  MAX_PASSWORD_LENGTH,
  MAX_RECOVERY_ANSWER_LENGTH,
  MIN_PASSWORD_LENGTH,
  RECOVERY_QUESTION_IDS,
  SESSION_TTL_MS,
} from './policy.js'

const STATE_VERSION = 2
const KDF = Object.freeze({ algorithm: 'scrypt', N: 32768, r: 8, p: 1, keyLength: 64, maxmem: 96 * 1024 * 1024 })

export class GateError extends Error {
  constructor(code, message = code) {
    super(message)
    this.name = 'GateError'
    this.code = code
  }
}

function freshState() {
  return { version: STATE_VERSION, password: null, recovery: null, failedAttempts: 0, lockUntil: 0 }
}

function isRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function decodeField(value, expectedBytes) {
  if (typeof value !== 'string' || value.length === 0) return null
  const bytes = Buffer.from(value, 'base64url')
  if (bytes.toString('base64url') !== value || bytes.length !== expectedBytes) return null
  return bytes
}

function readHashRecord(value) {
  if (!isRecord(value)) throw new GateError('STATE_UNAVAILABLE')
  if (
    value.algorithm !== KDF.algorithm
    || value.N !== KDF.N
    || value.r !== KDF.r
    || value.p !== KDF.p
    || value.keyLength !== KDF.keyLength
  ) throw new GateError('STATE_UNAVAILABLE')
  if (decodeField(value.salt, 16) === null || decodeField(value.hash, KDF.keyLength) === null) {
    throw new GateError('STATE_UNAVAILABLE')
  }
  return {
    algorithm: KDF.algorithm,
    N: KDF.N,
    r: KDF.r,
    p: KDF.p,
    keyLength: KDF.keyLength,
    salt: value.salt,
    hash: value.hash,
  }
}

function readStoredPassword(value) {
  return value === null ? null : readHashRecord(value)
}

function readStoredRecovery(value) {
  if (value === null || value === undefined) return null
  if (!isRecord(value) || typeof value.questionId !== 'string' || !RECOVERY_QUESTION_IDS.includes(value.questionId)) {
    throw new GateError('STATE_UNAVAILABLE')
  }
  return { ...readHashRecord(value), questionId: value.questionId }
}

function parseStoredState(raw) {
  let value
  try {
    value = JSON.parse(raw)
  } catch {
    throw new GateError('STATE_UNAVAILABLE')
  }
  if (!isRecord(value) || (value.version !== 1 && value.version !== STATE_VERSION)) {
    throw new GateError('STATE_UNAVAILABLE')
  }
  if (!Number.isInteger(value.failedAttempts) || value.failedAttempts < 0 || value.failedAttempts > MAX_FAILED_ATTEMPTS) {
    throw new GateError('STATE_UNAVAILABLE')
  }
  if (typeof value.lockUntil !== 'number' || !Number.isFinite(value.lockUntil) || value.lockUntil < 0) {
    throw new GateError('STATE_UNAVAILABLE')
  }
  const password = readStoredPassword(value.password)
  const recovery = password === null ? null : readStoredRecovery(value.recovery)
  if (password === null && (recovery !== null || value.failedAttempts !== 0 || value.lockUntil !== 0)) {
    throw new GateError('STATE_UNAVAILABLE')
  }
  return {
    version: STATE_VERSION,
    password,
    recovery,
    failedAttempts: value.failedAttempts,
    lockUntil: value.lockUntil,
  }
}

export function normalizeRecoveryAnswer(value) {
  if (typeof value !== 'string') return ''
  return value.normalize('NFKC').trim().toLowerCase().replace(/\s+/g, ' ')
}

function validRecoveryAnswer(answer) {
  return typeof answer === 'string'
    && answer.length <= MAX_RECOVERY_ANSWER_LENGTH
    && normalizeRecoveryAnswer(answer).length > 0
}

function deriveSecret(secret, stored) {
  return scryptSync(
    secret,
    Buffer.from(stored.salt, 'base64url'),
    stored.keyLength,
    { N: stored.N, r: stored.r, p: stored.p, maxmem: KDF.maxmem },
  )
}

function secretMatches(secret, stored) {
  const actual = deriveSecret(secret, stored)
  const expected = Buffer.from(stored.hash, 'base64url')
  return actual.length === expected.length && timingSafeEqual(actual, expected)
}

function makeHashRecord(secret) {
  const salt = randomBytes(16)
  const hash = scryptSync(secret, salt, KDF.keyLength, { N: KDF.N, r: KDF.r, p: KDF.p, maxmem: KDF.maxmem })
  return {
    algorithm: KDF.algorithm,
    N: KDF.N,
    r: KDF.r,
    p: KDF.p,
    keyLength: KDF.keyLength,
    salt: salt.toString('base64url'),
    hash: hash.toString('base64url'),
  }
}

function makePasswordRecord(password) {
  return makeHashRecord(password)
}

function makeRecoveryRecord(questionId, answer) {
  return { ...makeHashRecord(normalizeRecoveryAnswer(answer)), questionId }
}

function passwordMatches(password, storedPassword) {
  return secretMatches(password, storedPassword)
}

function recoveryAnswerMatches(answer, storedRecovery) {
  return secretMatches(normalizeRecoveryAnswer(answer), storedRecovery)
}

function invalidPassword(password) {
  return typeof password !== 'string'
    || password.length < MIN_PASSWORD_LENGTH
    || password.length > MAX_PASSWORD_LENGTH
    || password.trim().length === 0
}

function sleepSync(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
}

function writeStateAtomically(stateFile, state) {
  const directory = path.dirname(stateFile)
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
  const temporary = path.join(directory, `.state.${process.pid}.${randomBytes(8).toString('hex')}.tmp`)
  try {
    fs.writeFileSync(temporary, JSON.stringify(state), { encoding: 'utf8', mode: 0o600, flag: 'wx' })
    let lastError
    for (let attempt = 0; attempt < 4; attempt += 1) {
      try {
        fs.renameSync(temporary, stateFile)
        return
      } catch (error) {
        lastError = error
        if (!['EPERM', 'EACCES', 'EBUSY'].includes(error?.code) || attempt === 3) throw error
        sleepSync(25)
      }
    }
    throw lastError
  } finally {
    try {
      fs.unlinkSync(temporary)
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error
    }
  }
}

function legacyStateFile(env) {
  if (typeof env.DSH_HOME === 'string' && env.DSH_HOME.trim() !== '') {
    return path.join(path.resolve(env.DSH_HOME), 'local-password-gate', 'state.json')
  }
  return path.join(os.homedir(), '.dsh', 'local-password-gate', 'state.json')
}

/**
 * Pick the active profile's state file. The Host process does not inherit the
 * model-shell DSH_PROFILE_DIR variable, so callers pass profileContext.dir from
 * the running Host. Environment fallbacks keep standalone/test use possible.
 */
export function resolveStateFile(env = process.env, profileDir = undefined) {
  if (typeof profileDir === 'string' && profileDir.trim() !== '') {
    return path.join(path.resolve(profileDir), 'local-password-gate', 'state.json')
  }
  if (typeof env.DSH_PROFILE_DIR === 'string' && env.DSH_PROFILE_DIR.trim() !== '') {
    return path.join(path.resolve(env.DSH_PROFILE_DIR), 'local-password-gate', 'state.json')
  }
  return legacyStateFile(env)
}

/**
 * Version 1.0.0 resolved state through the model-shell environment, which the
 * Host process does not carry, and therefore fell back to the DSH home. Move
 * that plugin-owned file into the profile once a profile-aware Host starts.
 */
export function migrateLegacyStateFile(stateFile, env = process.env) {
  const legacyFile = legacyStateFile(env)
  if (path.resolve(legacyFile) === path.resolve(stateFile)) return false
  try {
    if (fs.existsSync(stateFile) || !fs.existsSync(legacyFile)) return false
    fs.mkdirSync(path.dirname(stateFile), { recursive: true, mode: 0o700 })
    try {
      fs.renameSync(legacyFile, stateFile)
      return true
    } catch {
      // Different volumes: fall back to an exclusive copy, then remove the old
      // file. A leftover old copy is harmless once the new state exists.
      fs.copyFileSync(legacyFile, stateFile, fs.constants.COPYFILE_EXCL)
      fs.chmodSync(stateFile, 0o600)
      try { fs.unlinkSync(legacyFile) } catch { /* old duplicate is not used */ }
      return true
    }
  } catch {
    return false
  }
}

/**
 * Host-owned password gate. All operations are serialized so parallel guesses
 * cannot race past the attempt limit.
 */
export class PasswordGate {
  #stateFile
  #now
  #state
  #unavailable = false
  #dirty = false
  #sessions = new Map()
  #queue = Promise.resolve()
  #sessionTtlMs
  #getIdleTimeoutMinutes

  constructor({
    stateFile,
    now = Date.now,
    sessionTtlMs = SESSION_TTL_MS,
    getIdleTimeoutMinutes = () => DEFAULT_IDLE_TIMEOUT_MINUTES,
  }) {
    if (typeof stateFile !== 'string' || stateFile.length === 0) throw new TypeError('stateFile must be a non-empty path')
    this.#stateFile = stateFile
    this.#now = now
    this.#sessionTtlMs = sessionTtlMs
    this.#getIdleTimeoutMinutes = getIdleTimeoutMinutes
    try {
      this.#state = parseStoredState(fs.readFileSync(stateFile, 'utf8'))
    } catch (error) {
      this.#state = freshState()
      if (error?.code !== 'ENOENT') this.#unavailable = true
    }
  }

  #run(operation) {
    const result = this.#queue.then(operation, operation)
    this.#queue = result.then(() => undefined, () => undefined)
    return result
  }

  #ensureLoaded() {
    if (!this.#unavailable) return
    try {
      this.#state = parseStoredState(fs.readFileSync(this.#stateFile, 'utf8'))
      this.#unavailable = false
      this.#dirty = false
    } catch (error) {
      if (error?.code === 'ENOENT') {
        this.#state = freshState()
        this.#unavailable = false
        this.#dirty = false
        return
      }
      throw new GateError('STATE_UNAVAILABLE')
    }
  }

  #prepare() {
    this.#ensureLoaded()
    if (this.#dirty) {
      try {
        writeStateAtomically(this.#stateFile, this.#state)
        this.#dirty = false
      } catch {
        // Keep enforcing the latest in-memory state; the next request retries
        // the write. A transient disk problem must not become a permanent lock.
      }
    }
  }

  #commitBestEffort(next) {
    this.#state = next
    try {
      writeStateAtomically(this.#stateFile, next)
      this.#dirty = false
    } catch {
      this.#dirty = true
    }
  }

  #commitStrict(next) {
    try {
      writeStateAtomically(this.#stateFile, next)
      this.#state = next
      this.#dirty = false
    } catch {
      throw new GateError('STATE_UNAVAILABLE')
    }
  }

  #refreshExpiredLock(now) {
    if (this.#state.lockUntil > 0 && now >= this.#state.lockUntil) {
      this.#commitBestEffort({ ...this.#state, failedAttempts: 0, lockUntil: 0 })
    }
  }

  #sessionFor(token, now) {
    if (typeof token !== 'string' || token.length === 0) return undefined
    const tokenHash = createHash('sha256').update(token).digest('hex')
    const session = this.#sessions.get(tokenHash)
    if (session === undefined) return undefined
    if (now >= session.expiresAt) {
      this.#sessions.delete(tokenHash)
      return undefined
    }
    return session
  }

  #isPendingRecovery(session) {
    return session !== undefined && session.pendingRecovery === true && this.#state.recovery === null
  }

  #revokeToken(token) {
    if (typeof token !== 'string' || token.length === 0) return false
    return this.#sessions.delete(createHash('sha256').update(token).digest('hex'))
  }

  #issueSession(now, pendingRecovery = false) {
    for (const [key, session] of this.#sessions) {
      if (now >= session.expiresAt) this.#sessions.delete(key)
    }
    const token = randomBytes(32).toString('base64url')
    this.#sessions.set(createHash('sha256').update(token).digest('hex'), {
      expiresAt: now + this.#sessionTtlMs,
      pendingRecovery,
    })
    return token
  }

  #promotePendingSessions() {
    for (const session of this.#sessions.values()) session.pendingRecovery = false
  }

  #fields(now, unlocked) {
    const locked = this.#state.lockUntil > now
    return {
      configured: this.#state.password !== null,
      unlocked,
      failedAttempts: this.#state.failedAttempts,
      remainingAttempts: locked ? 0 : Math.max(0, MAX_FAILED_ATTEMPTS - this.#state.failedAttempts),
      lockRemainingMs: locked ? Math.max(0, this.#state.lockUntil - now) : 0,
      serverNow: now,
      maxAttempts: MAX_FAILED_ATTEMPTS,
      lockDurationMs: LOCK_DURATION_MS,
      idleTimeoutMinutes: this.#getIdleTimeoutMinutes(),
      recoveryConfigured: this.#state.recovery !== null,
      recoveryQuestionId: this.#state.recovery?.questionId ?? null,
    }
  }

  async status(token) {
    return this.#run(() => {
      this.#prepare()
      const now = this.#now()
      this.#refreshExpiredLock(now)
      const session = this.#sessionFor(token, now)
      const recoveryPending = this.#isPendingRecovery(session)
      return {
        ok: true,
        ...this.#fields(now, session !== undefined && !recoveryPending),
        recoveryPending,
      }
    })
  }

  async setup(password, questionId, answer) {
    return this.#run(() => {
      this.#prepare()
      const now = this.#now()
      if (this.#state.password !== null) return { ok: false, code: 'ALREADY_CONFIGURED', ...this.#fields(now, false) }
      if (invalidPassword(password)) {
        return { ok: false, code: 'WEAK_PASSWORD', minLength: MIN_PASSWORD_LENGTH, maxLength: MAX_PASSWORD_LENGTH }
      }
      if (typeof questionId !== 'string' || !RECOVERY_QUESTION_IDS.includes(questionId)) {
        return { ok: false, code: 'INVALID_SECURITY_QUESTION', ...this.#fields(now, false) }
      }
      if (!validRecoveryAnswer(answer)) {
        return { ok: false, code: 'INVALID_RECOVERY_ANSWER', ...this.#fields(now, false) }
      }
      const next = {
        version: STATE_VERSION,
        password: makePasswordRecord(password),
        recovery: makeRecoveryRecord(questionId, answer),
        failedAttempts: 0,
        lockUntil: 0,
      }
      this.#commitStrict(next)
      this.#sessions.clear()
      const token = this.#issueSession(now)
      return { ok: true, token, recoveryRequired: false, ...this.#fields(now, true) }
    })
  }

  async unlock(token, password) {
    return this.#run(() => {
      this.#prepare()
      const now = this.#now()
      this.#refreshExpiredLock(now)
      const session = this.#sessionFor(token, now)
      if (session !== undefined && !this.#isPendingRecovery(session)) {
        return { ok: true, token, recoveryRequired: false, ...this.#fields(now, true) }
      }
      if (this.#state.password === null) return { ok: false, code: 'NOT_CONFIGURED', ...this.#fields(now, false) }
      if (this.#state.lockUntil > now) return { ok: false, code: 'LOCKED', ...this.#fields(now, false) }
      if (typeof password !== 'string' || password.length === 0 || password.length > MAX_PASSWORD_LENGTH) {
        throw new GateError('INVALID_REQUEST')
      }

      if (passwordMatches(password, this.#state.password)) {
        if (this.#state.failedAttempts !== 0 || this.#state.lockUntil !== 0) {
          this.#commitBestEffort({ ...this.#state, failedAttempts: 0, lockUntil: 0 })
        }
        const recoveryRequired = this.#state.recovery === null
        const newToken = this.#issueSession(now, recoveryRequired)
        return { ok: true, token: newToken, recoveryRequired, ...this.#fields(now, !recoveryRequired) }
      }

      const failedAttempts = this.#state.failedAttempts + 1
      const locked = failedAttempts >= MAX_FAILED_ATTEMPTS
      const next = {
        ...this.#state,
        failedAttempts,
        lockUntil: locked ? now + LOCK_DURATION_MS : 0,
      }
      this.#commitBestEffort(next)
      return { ok: false, code: locked ? 'LOCKED' : 'WRONG_PASSWORD', ...this.#fields(now, false) }
    })
  }

  async addRecovery(token, questionId, answer) {
    return this.#run(() => {
      this.#prepare()
      const now = this.#now()
      this.#refreshExpiredLock(now)
      const session = this.#sessionFor(token, now)
      if (session === undefined) return { ok: false, code: 'SESSION_EXPIRED', ...this.#fields(now, false) }
      if (this.#state.password === null) return { ok: false, code: 'NOT_CONFIGURED', ...this.#fields(now, false) }
      if (this.#state.recovery !== null) {
        session.pendingRecovery = false
        return { ok: true, token, recoveryRequired: false, ...this.#fields(now, true) }
      }
      if (typeof questionId !== 'string' || !RECOVERY_QUESTION_IDS.includes(questionId)) {
        return { ok: false, code: 'INVALID_SECURITY_QUESTION', ...this.#fields(now, false) }
      }
      if (!validRecoveryAnswer(answer)) {
        return { ok: false, code: 'INVALID_RECOVERY_ANSWER', ...this.#fields(now, false) }
      }
      const next = {
        ...this.#state,
        version: STATE_VERSION,
        recovery: makeRecoveryRecord(questionId, answer),
      }
      this.#commitStrict(next)
      this.#promotePendingSessions()
      return { ok: true, token, recoveryRequired: false, ...this.#fields(now, true) }
    })
  }

  async recover(answer, newPassword) {
    return this.#run(() => {
      this.#prepare()
      const now = this.#now()
      this.#refreshExpiredLock(now)
      if (this.#state.password === null) return { ok: false, code: 'NOT_CONFIGURED', ...this.#fields(now, false) }
      if (this.#state.lockUntil > now) return { ok: false, code: 'LOCKED', ...this.#fields(now, false) }
      if (this.#state.recovery === null) return { ok: false, code: 'RECOVERY_NOT_CONFIGURED', ...this.#fields(now, false) }
      if (!validRecoveryAnswer(answer)) {
        return { ok: false, code: 'INVALID_RECOVERY_ANSWER', ...this.#fields(now, false) }
      }

      if (!recoveryAnswerMatches(answer, this.#state.recovery)) {
        const failedAttempts = this.#state.failedAttempts + 1
        const locked = failedAttempts >= MAX_FAILED_ATTEMPTS
        const next = {
          ...this.#state,
          failedAttempts,
          lockUntil: locked ? now + LOCK_DURATION_MS : 0,
        }
        this.#commitBestEffort(next)
        return { ok: false, code: locked ? 'LOCKED' : 'WRONG_ANSWER', ...this.#fields(now, false) }
      }

      // A correct recovery answer clears earlier misses. Invalid replacement
      // passwords are validation feedback, not another failed guess.
      if (this.#state.failedAttempts !== 0 || this.#state.lockUntil !== 0) {
        this.#commitBestEffort({ ...this.#state, failedAttempts: 0, lockUntil: 0 })
      }
      if (invalidPassword(newPassword)) {
        return { ok: false, code: 'WEAK_PASSWORD', minLength: MIN_PASSWORD_LENGTH, maxLength: MAX_PASSWORD_LENGTH }
      }
      if (passwordMatches(newPassword, this.#state.password)) {
        return { ok: false, code: 'SAME_PASSWORD', ...this.#fields(now, false) }
      }

      const next = {
        ...this.#state,
        version: STATE_VERSION,
        password: makePasswordRecord(newPassword),
        failedAttempts: 0,
        lockUntil: 0,
      }
      this.#commitStrict(next)
      this.#sessions.clear()
      const token = this.#issueSession(now)
      return { ok: true, token, recoveryRequired: false, ...this.#fields(now, true) }
    })
  }

  async lock(token) {
    return this.#run(() => {
      this.#prepare()
      const now = this.#now()
      this.#refreshExpiredLock(now)
      this.#revokeToken(token)
      return { ok: true, recoveryPending: false, ...this.#fields(now, false) }
    })
  }

  async close() {
    await this.#run(() => {
      this.#sessions.clear()
    })
  }
}

export function createPasswordGate(options) {
  return new PasswordGate(options)
}
