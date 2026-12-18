import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'

import { GateError, createPasswordGate, migrateLegacyStateFile, resolveStateFile } from '../gate-core.js'
import {
  LOCK_DURATION_MS,
  MAX_FAILED_ATTEMPTS,
  MAX_PASSWORD_LENGTH,
  MAX_RECOVERY_ANSWER_LENGTH,
  RECOVERY_QUESTION_IDS,
} from '../policy.js'

const PASSWORD = 'correct horse battery staple'
const NEW_PASSWORD = 'a completely new password 2026'
const QUESTION_ID = 'favorite-book'
const ANSWER = 'The Little Prince'
const REMOVED_TEST_PASSWORD = 'temporary-test-password-only'

function stateFileFor(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'lpg-core-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  return path.join(directory, 'state.json')
}

function isGateError(code) {
  return error => error instanceof GateError && error.code === code
}

async function configure(gate, password = PASSWORD, questionId = QUESTION_ID, answer = ANSWER) {
  const result = await gate.setup(password, questionId, answer)
  assert.equal(result.ok, true, `setup helper failed: ${JSON.stringify(result)}`)
  return result
}

test('first run requires a password, a listed question, and a non-empty hashed answer', async t => {
  const stateFile = stateFileFor(t)
  const gate = createPasswordGate({ stateFile })

  const initial = await gate.status()
  assert.deepEqual(
    {
      configured: initial.configured,
      unlocked: initial.unlocked,
      remaining: initial.remainingAttempts,
      recoveryConfigured: initial.recoveryConfigured,
      recoveryQuestionId: initial.recoveryQuestionId,
    },
    { configured: false, unlocked: false, remaining: MAX_FAILED_ATTEMPTS, recoveryConfigured: false, recoveryQuestionId: null },
  )
  assert.ok(RECOVERY_QUESTION_IDS.length >= 3)

  for (const weak of ['', 'short', '        ', 'x'.repeat(MAX_PASSWORD_LENGTH + 1), 42, null]) {
    const rejected = await gate.setup(weak, QUESTION_ID, ANSWER)
    assert.equal(rejected.code, 'WEAK_PASSWORD')
  }
  for (const questionId of ['', 'not-a-question', null, 42]) {
    assert.equal((await gate.setup(PASSWORD, questionId, ANSWER)).code, 'INVALID_SECURITY_QUESTION')
  }
  for (const answer of ['', '       ', 42, null, 'x'.repeat(MAX_RECOVERY_ANSWER_LENGTH + 1)]) {
    assert.equal((await gate.setup(PASSWORD, QUESTION_ID, answer)).code, 'INVALID_RECOVERY_ANSWER')
  }
  assert.equal(fs.existsSync(stateFile), false, 'invalid setup must not write a password')

  const configured = await configure(gate)
  assert.equal(configured.unlocked, true)
  assert.equal(configured.recoveryRequired, false)
  assert.equal(configured.recoveryConfigured, true)
  assert.equal(configured.recoveryQuestionId, QUESTION_ID)
  assert.equal(typeof configured.token, 'string')
  assert.ok(configured.token.length >= 40)

  const raw = fs.readFileSync(stateFile, 'utf8')
  assert.equal(raw.includes(PASSWORD), false)
  assert.equal(raw.includes('correct horse'), false)
  assert.equal(raw.includes(ANSWER), false)
  assert.equal(raw.includes('Little Prince'), false)
  const stored = JSON.parse(raw)
  assert.equal(stored.version, 2)
  assert.equal(stored.password.algorithm, 'scrypt')
  assert.equal(stored.password.N, 32768)
  assert.equal(stored.password.r, 8)
  assert.equal(stored.password.p, 1)
  assert.equal(stored.failedAttempts, 0)
  assert.equal(stored.lockUntil, 0)
  assert.equal(stored.recovery.questionId, QUESTION_ID)
  assert.equal(stored.recovery.algorithm, 'scrypt')
  assert.notEqual(stored.recovery.salt, stored.password.salt)
  assert.notEqual(stored.recovery.hash, stored.password.hash)

  assert.equal((await gate.status(configured.token)).unlocked, true)
  assert.equal((await gate.status('not-a-session')).unlocked, false)
  assert.equal((await gate.status(configured.token + 'x')).unlocked, false)

  const lockedSetup = await gate.setup('another password entirely', 'first-school', 'Another answer')
  assert.equal(lockedSetup.code, 'ALREADY_CONFIGURED')

  // Sessions are deliberately process-local: a Host restart asks again.
  const restarted = createPasswordGate({ stateFile })
  assert.equal((await restarted.status(configured.token)).unlocked, false)
  const afterRestart = await restarted.unlock(configured.token, PASSWORD)
  assert.equal(afterRestart.ok, true)
  assert.equal(afterRestart.unlocked, true)
  assert.equal(afterRestart.recoveryRequired, false)
  assert.notEqual(afterRestart.token, configured.token)
  assert.equal((await restarted.status(configured.token)).unlocked, false)
  assert.equal((await restarted.status(afterRestart.token)).unlocked, true)
})

test('three wrong passwords lock for exactly five minutes, including after restart', async t => {
  const stateFile = stateFileFor(t)
  let now = 1_000_000
  const gate = createPasswordGate({ stateFile, now: () => now })
  await configure(gate)

  const first = await gate.unlock(undefined, 'wrong one')
  assert.deepEqual(
    { ok: first.ok, code: first.code, remaining: first.remainingAttempts, lock: first.lockRemainingMs },
    { ok: false, code: 'WRONG_PASSWORD', remaining: 2, lock: 0 },
  )
  const second = await gate.unlock(undefined, 'wrong two')
  assert.deepEqual(
    { code: second.code, remaining: second.remainingAttempts, failed: second.failedAttempts },
    { code: 'WRONG_PASSWORD', remaining: 1, failed: 2 },
  )
  const third = await gate.unlock(undefined, 'wrong three')
  assert.equal(third.code, 'LOCKED')
  assert.equal(third.failedAttempts, MAX_FAILED_ATTEMPTS)
  assert.equal(third.remainingAttempts, 0)
  assert.equal(third.lockRemainingMs, LOCK_DURATION_MS)
  assert.equal(third.serverNow, now)

  // Even the correct password is refused while the cooldown is active.
  const duringLock = await gate.unlock(undefined, PASSWORD)
  assert.equal(duringLock.code, 'LOCKED')
  assert.equal(duringLock.lockRemainingMs, LOCK_DURATION_MS)

  // More guesses neither extend nor shorten the cooldown.
  now += 60_000
  const duringLockAgain = await gate.unlock(undefined, 'anything')
  assert.equal(duringLockAgain.code, 'LOCKED')
  assert.equal(duringLockAgain.lockRemainingMs, LOCK_DURATION_MS - 60_000)
  assert.equal((await gate.status()).lockRemainingMs, LOCK_DURATION_MS - 60_000)

  // A Host restart while locked cannot reset the cooldown.
  const restarted = createPasswordGate({ stateFile, now: () => now })
  const restartedAttempt = await restarted.unlock(undefined, PASSWORD)
  assert.equal(restartedAttempt.code, 'LOCKED')
  assert.equal(restartedAttempt.lockRemainingMs, LOCK_DURATION_MS - 60_000)

  now += LOCK_DURATION_MS - 60_000 - 1
  assert.equal((await restarted.unlock(undefined, PASSWORD)).code, 'LOCKED')

  now += 1
  const unlocked = await restarted.unlock(undefined, PASSWORD)
  assert.equal(unlocked.ok, true)
  assert.equal(unlocked.unlocked, true)
  assert.equal(unlocked.failedAttempts, 0)
  assert.equal(unlocked.lockRemainingMs, 0)
  assert.equal(unlocked.remainingAttempts, MAX_FAILED_ATTEMPTS)

  const freshCount = await restarted.unlock(undefined, 'new wrong password')
  assert.equal(freshCount.code, 'WRONG_PASSWORD')
  assert.equal(freshCount.remainingAttempts, MAX_FAILED_ATTEMPTS - 1)
})

test('wrong-attempt progress survives a Host restart', async t => {
  const stateFile = stateFileFor(t)
  const firstProcess = createPasswordGate({ stateFile })
  await configure(firstProcess)
  assert.equal((await firstProcess.unlock(undefined, 'bad guess 1')).remainingAttempts, 2)
  assert.equal((await firstProcess.unlock(undefined, 'bad guess 2')).remainingAttempts, 1)

  const secondProcess = createPasswordGate({ stateFile })
  assert.equal((await secondProcess.status()).remainingAttempts, 1)
  const third = await secondProcess.unlock(undefined, 'bad guess 3')
  assert.equal(third.code, 'LOCKED')
  assert.equal(third.lockRemainingMs, LOCK_DURATION_MS)
})

test('a successful unlock resets earlier failures', async t => {
  const stateFile = stateFileFor(t)
  const gate = createPasswordGate({ stateFile })
  await configure(gate)
  assert.equal((await gate.unlock(undefined, 'wrong 1')).remainingAttempts, 2)
  assert.equal((await gate.unlock(undefined, 'wrong 2')).remainingAttempts, 1)
  const success = await gate.unlock(undefined, PASSWORD)
  assert.equal(success.ok, true)
  assert.equal(success.failedAttempts, 0)
  const nextWrong = await gate.unlock(undefined, 'wrong again')
  assert.equal(nextWrong.code, 'WRONG_PASSWORD')
  assert.equal(nextWrong.remainingAttempts, 2)
})

test('parallel guesses are serialized and cannot exceed the attempt limit', async t => {
  const stateFile = stateFileFor(t)
  const gate = createPasswordGate({ stateFile, now: () => 1_000_000 })
  await configure(gate)
  const guesses = Array.from({ length: 8 }, (_, index) => gate.unlock(undefined, `parallel-wrong-${index}`))
  const results = await Promise.all(guesses)
  assert.equal(results.filter(result => result.code === 'WRONG_PASSWORD').length, 2)
  assert.equal(results.filter(result => result.code === 'LOCKED').length, 6)
  assert.equal(results.filter(result => result.ok).length, 0)
  assert.equal(results.at(-1).lockRemainingMs, LOCK_DURATION_MS)
  assert.equal((await gate.status()).failedAttempts, MAX_FAILED_ATTEMPTS)
})

test('malformed or empty unlock input is rejected without spending an attempt', async t => {
  const stateFile = stateFileFor(t)
  const gate = createPasswordGate({ stateFile })
  await configure(gate)
  await assert.rejects(() => gate.unlock(undefined, ''), isGateError('INVALID_REQUEST'))
  await assert.rejects(() => gate.unlock(undefined, 12345), isGateError('INVALID_REQUEST'))
  await assert.rejects(() => gate.unlock(undefined, 'x'.repeat(MAX_PASSWORD_LENGTH + 1)), isGateError('INVALID_REQUEST'))
  const status = await gate.status()
  assert.equal(status.failedAttempts, 0)
  assert.equal(status.remainingAttempts, MAX_FAILED_ATTEMPTS)
})

test('unlock sessions expire and remain bound to one Host process', async t => {
  const stateFile = stateFileFor(t)
  let now = 42_000
  const gate = createPasswordGate({ stateFile, now: () => now, sessionTtlMs: 1_000 })
  const setup = await configure(gate)
  assert.equal((await gate.status(setup.token)).unlocked, true)
  now += 999
  assert.equal((await gate.status(setup.token)).unlocked, true)
  now += 1
  assert.equal((await gate.status(setup.token)).unlocked, false)
  const again = await gate.unlock(setup.token, PASSWORD)
  assert.equal(again.ok, true)
  assert.equal((await gate.status(setup.token)).unlocked, false)
  assert.equal((await gate.status(again.token)).unlocked, true)
})

test('responses carry the live configured idle timeout', async t => {
  const stateFile = stateFileFor(t)
  let minutes = 5
  const gate = createPasswordGate({ stateFile, getIdleTimeoutMinutes: () => minutes })
  assert.equal((await gate.status()).idleTimeoutMinutes, 5)
  await configure(gate)

  minutes = 12
  assert.equal((await gate.status()).idleTimeoutMinutes, 12)
  const unlocked = await gate.unlock(undefined, PASSWORD)
  assert.equal(unlocked.ok, true)
  assert.equal(unlocked.idleTimeoutMinutes, 12)
  const wrong = await gate.unlock(undefined, 'wrong')
  assert.equal(wrong.idleTimeoutMinutes, 12)

  minutes = 1440
  assert.equal((await gate.status()).idleTimeoutMinutes, 1440)
})

test('locking one page session revokes only that page token', async t => {
  const stateFile = stateFileFor(t)
  const gate = createPasswordGate({ stateFile })
  const firstTab = await configure(gate)
  const secondTab = await gate.unlock(undefined, PASSWORD)
  assert.equal(secondTab.ok, true)
  assert.equal((await gate.status(firstTab.token)).unlocked, true)
  assert.equal((await gate.status(secondTab.token)).unlocked, true)

  const locked = await gate.lock(firstTab.token)
  assert.equal(locked.ok, true)
  assert.equal(locked.unlocked, false)
  assert.equal((await gate.status(firstTab.token)).unlocked, false)
  assert.equal((await gate.status(secondTab.token)).unlocked, true)

  const reentered = await gate.unlock(firstTab.token, PASSWORD)
  assert.equal(reentered.ok, true)
  assert.equal(reentered.unlocked, true)
  assert.notEqual(reentered.token, firstTab.token)
})

test('forgot password: correct answer changes the password, rejects reuse, and revokes old sessions', async t => {
  const stateFile = stateFileFor(t)
  const gate = createPasswordGate({ stateFile })
  const configured = await configure(gate)
  const before = JSON.parse(fs.readFileSync(stateFile, 'utf8'))
  const otherSession = await gate.unlock(undefined, PASSWORD)

  const wrongAnswer = await gate.recover('Not the answer', NEW_PASSWORD)
  assert.equal(wrongAnswer.code, 'WRONG_ANSWER')
  assert.equal(wrongAnswer.remainingAttempts, 2)

  // Correct answers ignore surrounding whitespace, case, and repeated spaces.
  const same = await gate.recover('  the   LITTLE prince ', PASSWORD)
  assert.equal(same.ok, false)
  assert.equal(same.code, 'SAME_PASSWORD')
  assert.equal(same.failedAttempts, 0, 'a correct answer clears the earlier miss even when the new password is rejected')
  assert.equal(same.recoveryQuestionId, QUESTION_ID)
  assert.equal((await gate.unlock(undefined, PASSWORD)).ok, true, 'the old password still works before a successful change')

  const weak = await gate.recover(ANSWER, 'short')
  assert.equal(weak.code, 'WEAK_PASSWORD')

  const changed = await gate.recover('THE LITTLE PRINCE', NEW_PASSWORD)
  assert.equal(changed.ok, true)
  assert.equal(changed.unlocked, true)
  assert.equal(changed.recoveryConfigured, true)
  assert.equal(changed.recoveryQuestionId, QUESTION_ID)
  assert.equal(typeof changed.token, 'string')
  assert.notEqual(changed.token, configured.token)
  assert.notEqual(changed.token, otherSession.token)

  // Password changes invalidate every old password-derived session.
  assert.equal((await gate.status(configured.token)).unlocked, false)
  assert.equal((await gate.status(otherSession.token)).unlocked, false)
  assert.equal((await gate.status(changed.token)).unlocked, true)

  const oldPassword = await gate.unlock(undefined, PASSWORD)
  assert.equal(oldPassword.code, 'WRONG_PASSWORD')
  const newPassword = await gate.unlock(undefined, NEW_PASSWORD)
  assert.equal(newPassword.ok, true)
  assert.equal(newPassword.unlocked, true)

  const afterRaw = fs.readFileSync(stateFile, 'utf8')
  const after = JSON.parse(afterRaw)
  assert.notEqual(after.password.hash, before.password.hash)
  assert.equal(after.recovery.questionId, QUESTION_ID)
  assert.equal(after.recovery.hash, before.recovery.hash)
  assert.equal(afterRaw.includes(NEW_PASSWORD), false)
  assert.equal(afterRaw.includes(ANSWER), false)
})

test('wrong recovery answers share the three-strike five-minute cooldown', async t => {
  const stateFile = stateFileFor(t)
  let now = 900_000
  const gate = createPasswordGate({ stateFile, now: () => now })
  await configure(gate)

  assert.equal((await gate.recover('wrong answer one', NEW_PASSWORD)).code, 'WRONG_ANSWER')
  assert.equal((await gate.recover('wrong answer two', NEW_PASSWORD)).remainingAttempts, 1)
  const locked = await gate.recover('wrong answer three', NEW_PASSWORD)
  assert.equal(locked.code, 'LOCKED')
  assert.equal(locked.lockRemainingMs, LOCK_DURATION_MS)
  assert.equal(locked.remainingAttempts, 0)

  // Neither a correct recovery answer nor the old password is evaluated during
  // the cooldown, and neither can change the password.
  assert.equal((await gate.recover(ANSWER, NEW_PASSWORD)).code, 'LOCKED')
  assert.equal((await gate.unlock(undefined, PASSWORD)).code, 'LOCKED')
  assert.equal((await gate.unlock(undefined, NEW_PASSWORD)).code, 'LOCKED')

  const restarted = createPasswordGate({ stateFile, now: () => now })
  assert.equal((await restarted.recover(ANSWER, NEW_PASSWORD)).code, 'LOCKED')

  now += LOCK_DURATION_MS
  assert.equal((await restarted.unlock(undefined, PASSWORD)).ok, true)
  const changed = await restarted.recover(ANSWER, NEW_PASSWORD)
  assert.equal(changed.ok, true)
  assert.equal(changed.unlocked, true)
  assert.equal((await restarted.unlock(undefined, NEW_PASSWORD)).ok, true)
})

test('invalid recovery input is rejected without spending an attempt', async t => {
  const stateFile = stateFileFor(t)
  const gate = createPasswordGate({ stateFile })
  await configure(gate)
  for (const answer of ['', '   ', 42, null, 'x'.repeat(MAX_RECOVERY_ANSWER_LENGTH + 1)]) {
    assert.equal((await gate.recover(answer, NEW_PASSWORD)).code, 'INVALID_RECOVERY_ANSWER')
  }
  const status = await gate.status()
  assert.equal(status.failedAttempts, 0)
  assert.equal(status.remainingAttempts, MAX_FAILED_ATTEMPTS)
})

test('legacy password-only state requires setting a recovery question after the next unlock', async t => {
  const seedFile = stateFileFor(t)
  const seed = createPasswordGate({ stateFile: seedFile })
  await configure(seed)
  const legacy = JSON.parse(fs.readFileSync(seedFile, 'utf8'))
  delete legacy.recovery
  legacy.version = 1

  const stateFile = stateFileFor(t)
  fs.writeFileSync(stateFile, JSON.stringify(legacy))
  const gate = createPasswordGate({ stateFile })

  const before = await gate.status()
  assert.equal(before.configured, true)
  assert.equal(before.unlocked, false)
  assert.equal(before.recoveryConfigured, false)
  assert.equal(before.recoveryQuestionId, null)

  const unlocked = await gate.unlock(undefined, PASSWORD)
  assert.equal(unlocked.ok, true)
  assert.equal(unlocked.unlocked, false)
  assert.equal(unlocked.recoveryRequired, true)
  assert.equal(unlocked.recoveryConfigured, false)
  assert.equal(typeof unlocked.token, 'string')

  const pending = await gate.status(unlocked.token)
  assert.equal(pending.ok, true)
  assert.equal(pending.unlocked, false)
  assert.equal(pending.recoveryPending, true)
  assert.equal(pending.recoveryConfigured, false)

  assert.equal((await gate.addRecovery('invalid-token', QUESTION_ID, ANSWER)).code, 'SESSION_EXPIRED')
  assert.equal((await gate.addRecovery(unlocked.token, 'not-a-question', ANSWER)).code, 'INVALID_SECURITY_QUESTION')
  assert.equal((await gate.addRecovery(unlocked.token, QUESTION_ID, '    ')).code, 'INVALID_RECOVERY_ANSWER')

  const saved = await gate.addRecovery(unlocked.token, 'favorite-food', '  dumplings ')
  assert.equal(saved.ok, true)
  assert.equal(saved.unlocked, true)
  assert.equal(saved.recoveryConfigured, true)
  assert.equal(saved.recoveryQuestionId, 'favorite-food')
  assert.equal(saved.token, unlocked.token)
  const after = await gate.status(unlocked.token)
  assert.equal(after.unlocked, true)
  assert.equal(after.recoveryPending, false)
  assert.equal(after.recoveryConfigured, true)

  const diskRaw = fs.readFileSync(stateFile, 'utf8')
  const disk = JSON.parse(diskRaw)
  assert.equal(disk.version, 2)
  assert.equal(disk.recovery.questionId, 'favorite-food')
  assert.equal(diskRaw.includes('dumplings'), false)

  // Retrying a lost response is idempotent and cannot overwrite the saved question.
  const retried = await gate.addRecovery(unlocked.token, 'birth-city', 'Some other answer')
  assert.equal(retried.ok, true)
  assert.equal(retried.recoveryQuestionId, 'favorite-food')

  const changed = await gate.recover('DUMPLINGS', NEW_PASSWORD)
  assert.equal(changed.ok, true)
  assert.equal(changed.unlocked, true)
  assert.equal((await gate.unlock(undefined, NEW_PASSWORD)).ok, true)
})

test('corrupt state fails closed and cannot be overwritten by setup', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'lpg-corrupt-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  const stateFile = path.join(directory, 'state.json')
  const samples = [
    '{not json',
    JSON.stringify({ version: 3, password: null, failedAttempts: 0, lockUntil: 0 }),
    JSON.stringify({ version: 1, password: { algorithm: 'scrypt', N: 2, r: 8, p: 1, keyLength: 64, salt: 'x', hash: 'y' }, failedAttempts: 0, lockUntil: 0 }),
    JSON.stringify({ version: 1, password: null, failedAttempts: 1, lockUntil: 0 }),
    JSON.stringify({ version: 1, password: null, failedAttempts: 0, lockUntil: -1 }),
  ]
  for (const sample of samples) {
    fs.writeFileSync(stateFile, sample)
    const gate = createPasswordGate({ stateFile })
    await assert.rejects(() => gate.status(), isGateError('STATE_UNAVAILABLE'))
    await assert.rejects(() => gate.setup(PASSWORD, QUESTION_ID, ANSWER), isGateError('STATE_UNAVAILABLE'))
    assert.equal(fs.readFileSync(stateFile, 'utf8'), sample)
  }
})

test('a repaired state path recovers on retry instead of staying unavailable', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'lpg-repair-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  const stateFile = path.join(directory, 'state.json')
  fs.writeFileSync(stateFile, '{corrupt')
  const gate = createPasswordGate({ stateFile })
  await assert.rejects(() => gate.status(), isGateError('STATE_UNAVAILABLE'))

  // Removing the damaged file is the documented local reset; the same Host
  // process must notice on the next request, without a restart.
  fs.rmSync(stateFile)
  const reset = await gate.status()
  assert.equal(reset.configured, false)
  await configure(gate)
  assert.equal((await gate.status()).configured, true)
})

test('a transient state-write failure keeps counting attempts and recovers on later requests', async t => {
  const stateFile = stateFileFor(t)
  const gate = createPasswordGate({ stateFile, now: () => 500_000 })
  await configure(gate)

  // Replace the file with a directory for a while so atomic replacement fails.
  fs.rmSync(stateFile)
  fs.mkdirSync(stateFile)
  const first = await gate.unlock(undefined, 'wrong while disk is blocked')
  assert.equal(first.code, 'WRONG_PASSWORD')
  assert.equal(first.failedAttempts, 1)
  assert.equal(first.remainingAttempts, 2)

  // Status still works from memory and must not turn a disk problem into a
  // permanent 503 lock screen.
  const whileBlocked = await gate.status()
  assert.equal(whileBlocked.ok, true)
  assert.equal(whileBlocked.failedAttempts, 1)

  fs.rmdirSync(stateFile)
  const recovered = await gate.status()
  assert.equal(recovered.ok, true)
  assert.equal(recovered.failedAttempts, 1)
  assert.equal(recovered.remainingAttempts, 2)
  assert.equal(JSON.parse(fs.readFileSync(stateFile, 'utf8')).failedAttempts, 1)

  assert.equal((await gate.unlock(undefined, 'wrong again')).remainingAttempts, 1)
  assert.equal((await gate.unlock(undefined, 'wrong a third time')).code, 'LOCKED')
})

test('a failed setup write can be retried after storage becomes writable', async t => {
  const stateFile = stateFileFor(t)
  const gate = createPasswordGate({ stateFile })
  fs.mkdirSync(stateFile)
  await assert.rejects(() => gate.setup(PASSWORD, QUESTION_ID, ANSWER), isGateError('STATE_UNAVAILABLE'))
  assert.equal((await gate.status()).configured, false)

  fs.rmdirSync(stateFile)
  const setup = await configure(gate)
  assert.equal((await gate.status(setup.token)).unlocked, true)
})

test('removing the state file is the documented local recovery path', async t => {
  const stateFile = stateFileFor(t)
  const gate = createPasswordGate({ stateFile })
  await configure(gate)
  fs.rmSync(stateFile)
  const reset = createPasswordGate({ stateFile })
  const status = await reset.status()
  assert.equal(status.configured, false)
  assert.equal(status.unlocked, false)
})

test('the removed temporary testing path cannot unlock a locked gate', async t => {
  // The development-only option and branch were removed after the main suite
  // passed. Unknown constructor options must have no effect.
  const stateFile = stateFileFor(t)
  const gate = createPasswordGate({ stateFile, now: () => 123_456, testBypassPassword: REMOVED_TEST_PASSWORD })
  await configure(gate)
  for (let i = 0; i < MAX_FAILED_ATTEMPTS; i += 1) await gate.unlock(undefined, `wrong-${i}`)
  assert.equal((await gate.status()).lockRemainingMs, LOCK_DURATION_MS)

  const attempt = await gate.unlock(undefined, REMOVED_TEST_PASSWORD)
  assert.equal(attempt.ok, false)
  assert.equal(attempt.unlocked, false)
  assert.equal(attempt.code, 'LOCKED')
  assert.equal(attempt.lockRemainingMs, LOCK_DURATION_MS)
  assert.equal(attempt.token, undefined)
})

test('state path prefers the Host profile directory and falls back safely', () => {
  const profileDir = path.join('C:', 'profile-from-host')
  assert.equal(
    resolveStateFile(
      { DSH_PROFILE_DIR: path.join('C:', 'shell-profile'), DSH_HOME: path.join('C:', 'home') },
      profileDir,
    ),
    path.join(path.resolve(profileDir), 'local-password-gate', 'state.json'),
  )
  assert.equal(
    resolveStateFile({ DSH_PROFILE_DIR: path.join('C:', 'profile') }),
    path.join(path.resolve(path.join('C:', 'profile')), 'local-password-gate', 'state.json'),
  )
  assert.equal(
    resolveStateFile({ DSH_HOME: path.join('C:', 'home') }),
    path.join(path.resolve(path.join('C:', 'home')), 'local-password-gate', 'state.json'),
  )
  assert.match(resolveStateFile({}), /local-password-gate[\\/]state\.json$/)
})

test('legacy DSH-home state migrates into the profile once without losing the password', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'lpg-migrate-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  const env = { DSH_HOME: path.join(directory, 'home') }
  const profileDir = path.join(directory, 'profiles', 'desktop')
  const legacyFile = resolveStateFile(env)
  const profileFile = resolveStateFile(env, profileDir)
  await configure(createPasswordGate({ stateFile: legacyFile }))
  const before = fs.readFileSync(legacyFile)

  assert.equal(migrateLegacyStateFile(profileFile, env), true)
  assert.equal(fs.existsSync(legacyFile), false)
  assert.deepEqual(fs.readFileSync(profileFile), before)
  const migrated = createPasswordGate({ stateFile: profileFile })
  assert.equal((await migrated.status()).configured, true)
  assert.equal((await migrated.unlock(undefined, PASSWORD)).ok, true)

  // Never overwrite a profile state that already exists and never run twice.
  assert.equal(migrateLegacyStateFile(profileFile, env), false)
})
