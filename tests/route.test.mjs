import assert from 'node:assert/strict'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'

import { createPasswordGate } from '../gate-core.js'
import { API_PREFIX, createGateRequestHandler } from '../route.js'

const PASSWORD = 'route test password'
const NEW_PASSWORD = 'route replacement password 2026'
const QUESTION_ID = 'favorite-book'
const ANSWER = 'The Little Prince'

async function startServer(t, gate) {
  const errors = []
  const handler = createGateRequestHandler(gate, { logger: { error: (...args) => errors.push(args) } })
  const server = http.createServer(handler)
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => server.close(resolve)))
  const { port } = server.address()
  return {
    base: `http://127.0.0.1:${port}`,
    errors,
  }
}

function temporaryState(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'lpg-route-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  return path.join(directory, 'state.json')
}

async function post(base, action, body, headers = {}) {
  return fetch(`${base}${API_PREFIX}/${action}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  })
}

test('real HTTP round trip: status, setup, session status, wrong password, cooldown', async t => {
  const stateFile = temporaryState(t)
  const gate = createPasswordGate({ stateFile })
  const { base, errors } = await startServer(t, gate)

  const statusResponse = await post(base, 'status', {})
  assert.equal(statusResponse.status, 200)
  assert.equal(statusResponse.headers.get('cache-control'), 'no-store')
  assert.equal(statusResponse.headers.get('x-content-type-options'), 'nosniff')
  const initial = await statusResponse.json()
  assert.equal(initial.ok, true)
  assert.equal(initial.configured, false)
  assert.equal(initial.unlocked, false)
  assert.equal(initial.idleTimeoutMinutes, 5)
  assert.equal(initial.recoveryConfigured, false)
  assert.equal(initial.recoveryQuestionId, null)

  const weakResponse = await post(base, 'setup', { password: 'short', questionId: QUESTION_ID, answer: ANSWER })
  assert.equal(weakResponse.status, 200)
  assert.equal((await weakResponse.json()).code, 'WEAK_PASSWORD')

  const setupResponse = await post(base, 'setup', { password: PASSWORD, questionId: QUESTION_ID, answer: ANSWER })
  assert.equal(setupResponse.status, 200)
  const setup = await setupResponse.json()
  assert.equal(setup.ok, true)
  assert.equal(typeof setup.token, 'string')
  assert.equal(setup.unlocked, true)
  assert.equal(setup.idleTimeoutMinutes, 5)
  assert.equal(setup.recoveryConfigured, true)
  assert.equal(setup.recoveryQuestionId, QUESTION_ID)

  const withToken = await (await post(base, 'status', { token: setup.token })).json()
  assert.equal(withToken.configured, true)
  assert.equal(withToken.unlocked, true)
  assert.equal(withToken.recoveryConfigured, true)
  const withoutToken = await (await post(base, 'status', {})).json()
  assert.equal(withoutToken.unlocked, false)

  const wrongOne = await (await post(base, 'unlock', { password: 'wrong 1' })).json()
  assert.equal(wrongOne.code, 'WRONG_PASSWORD')
  assert.equal(wrongOne.remainingAttempts, 2)
  const wrongTwo = await (await post(base, 'unlock', { password: 'wrong 2' })).json()
  assert.equal(wrongTwo.remainingAttempts, 1)
  const wrongThree = await (await post(base, 'unlock', { password: 'wrong 3' })).json()
  assert.equal(wrongThree.code, 'LOCKED')
  assert.equal(wrongThree.remainingAttempts, 0)
  assert.ok(wrongThree.lockRemainingMs > 0)
  const lockedCorrect = await (await post(base, 'unlock', { password: PASSWORD })).json()
  assert.equal(lockedCorrect.code, 'LOCKED')
  assert.equal(errors.length, 0)
})

test('wrong methods, paths, JSON, media types, and oversized bodies are rejected cleanly', async t => {
  const stateFile = temporaryState(t)
  const gate = createPasswordGate({ stateFile })
  const { base, errors } = await startServer(t, gate)

  const wrongMethod = await fetch(`${base}${API_PREFIX}/status`, { method: 'GET' })
  assert.equal(wrongMethod.status, 405)
  assert.equal(wrongMethod.headers.get('allow'), 'POST')
  assert.equal((await wrongMethod.json()).code, 'METHOD_NOT_ALLOWED')

  const wrongPath = await post(base, 'not-an-action', {})
  assert.equal(wrongPath.status, 404)
  assert.equal((await wrongPath.json()).code, 'NOT_FOUND')

  const badJson = await post(base, 'status', '{"broken"')
  assert.equal(badJson.status, 400)
  assert.equal((await badJson.json()).code, 'INVALID_JSON')

  const wrongType = await fetch(`${base}${API_PREFIX}/status`, {
    method: 'POST',
    headers: { 'content-type': 'text/plain' },
    body: '{}',
  })
  assert.equal(wrongType.status, 415)
  assert.equal((await wrongType.json()).code, 'UNSUPPORTED_MEDIA_TYPE')

  const arrayBody = await post(base, 'status', '[]')
  assert.equal(arrayBody.status, 400)
  assert.equal((await arrayBody.json()).code, 'INVALID_REQUEST')

  const huge = JSON.stringify({ password: 'x'.repeat(5000) })
  const hugeResponse = await post(base, 'setup', huge)
  assert.equal(hugeResponse.status, 413)
  assert.equal((await hugeResponse.json()).code, 'PAYLOAD_TOO_LARGE')

  assert.equal((await post(base, 'setup', { password: PASSWORD, questionId: QUESTION_ID, answer: ANSWER })).status, 200)
  const invalidUnlock = await post(base, 'unlock', { password: '' })
  assert.equal(invalidUnlock.status, 400)
  assert.equal((await invalidUnlock.json()).code, 'INVALID_REQUEST')
  assert.equal(errors.length, 0)
})

test('an unavailable state store returns 503 and never reports unlocked', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'lpg-route-corrupt-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  const stateFile = path.join(directory, 'state.json')
  fs.writeFileSync(stateFile, '{corrupt')
  const gate = createPasswordGate({ stateFile })
  const { base, errors } = await startServer(t, gate)

  const response = await post(base, 'status', { token: 'anything' })
  assert.equal(response.status, 503)
  assert.deepEqual(await response.json(), { ok: false, code: 'STATE_UNAVAILABLE' })
  const setup = await post(base, 'setup', { password: PASSWORD, questionId: QUESTION_ID, answer: ANSWER })
  assert.equal(setup.status, 503)
  assert.equal((await setup.json()).code, 'STATE_UNAVAILABLE')
  assert.equal(fs.readFileSync(stateFile, 'utf8'), '{corrupt')
  assert.equal(errors.length, 0)
})

test('HTTP lock, forgotten-password recovery, and same-password rejection', async t => {
  const stateFile = temporaryState(t)
  const gate = createPasswordGate({ stateFile })
  const { base, errors } = await startServer(t, gate)

  const setup = await (await post(base, 'setup', { password: PASSWORD, questionId: QUESTION_ID, answer: ANSWER })).json()
  assert.equal(setup.ok, true)
  const locked = await (await post(base, 'lock', { token: setup.token })).json()
  assert.equal(locked.ok, true)
  assert.equal(locked.unlocked, false)
  assert.equal((await (await post(base, 'status', { token: setup.token })).json()).unlocked, false)

  const unlocked = await (await post(base, 'unlock', { password: PASSWORD })).json()
  assert.equal(unlocked.ok, true)
  assert.equal(unlocked.unlocked, true)

  const wrongAnswer = await (await post(base, 'recover', { answer: 'not the answer', newPassword: NEW_PASSWORD })).json()
  assert.equal(wrongAnswer.code, 'WRONG_ANSWER')
  assert.equal(wrongAnswer.remainingAttempts, 2)

  const same = await (await post(base, 'recover', { answer: '  the   little prince ', newPassword: PASSWORD })).json()
  assert.equal(same.ok, false)
  assert.equal(same.code, 'SAME_PASSWORD')
  assert.equal(same.failedAttempts, 0)

  const recovered = await (await post(base, 'recover', { answer: 'THE LITTLE PRINCE', newPassword: NEW_PASSWORD })).json()
  assert.equal(recovered.ok, true)
  assert.equal(recovered.unlocked, true)
  assert.notEqual(recovered.token, unlocked.token)
  assert.equal((await (await post(base, 'status', { token: unlocked.token })).json()).unlocked, false)
  assert.equal((await (await post(base, 'status', { token: recovered.token })).json()).unlocked, true)

  const oldPassword = await (await post(base, 'unlock', { password: PASSWORD })).json()
  assert.equal(oldPassword.code, 'WRONG_PASSWORD')
  const newPassword = await (await post(base, 'unlock', { password: NEW_PASSWORD })).json()
  assert.equal(newPassword.ok, true)
  assert.equal(newPassword.unlocked, true)
  assert.equal(errors.length, 0)
})

test('HTTP set-recovery upgrades a legacy password-only state', async t => {
  const seedFile = temporaryState(t)
  const seed = createPasswordGate({ stateFile: seedFile })
  const original = await seed.setup(PASSWORD, QUESTION_ID, ANSWER)
  assert.equal(original.ok, true)
  const legacy = JSON.parse(fs.readFileSync(seedFile, 'utf8'))
  delete legacy.recovery
  legacy.version = 1

  const stateFile = temporaryState(t)
  fs.writeFileSync(stateFile, JSON.stringify(legacy))
  const gate = createPasswordGate({ stateFile })
  const { base, errors } = await startServer(t, gate)

  const unlocked = await (await post(base, 'unlock', { password: PASSWORD })).json()
  assert.equal(unlocked.ok, true)
  assert.equal(unlocked.unlocked, false)
  assert.equal(unlocked.recoveryRequired, true)
  assert.equal((await (await post(base, 'status', { token: unlocked.token })).json()).recoveryPending, true)

  const saved = await (await post(base, 'set-recovery', {
    token: unlocked.token,
    questionId: 'birth-city',
    answer: ' Shanghai ',
  })).json()
  assert.equal(saved.ok, true)
  assert.equal(saved.unlocked, true)
  assert.equal(saved.recoveryQuestionId, 'birth-city')
  assert.equal((await (await post(base, 'status', { token: unlocked.token })).json()).unlocked, true)
  assert.equal(errors.length, 0)
})
