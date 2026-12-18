import { LOCK_DURATION_MS, MAX_FAILED_ATTEMPTS } from './policy.js'
import { GateError } from './gate-core.js'

export const API_PREFIX = '/local-password-gate'
const MAX_BODY_BYTES = 4096
const BODY_TIMEOUT_MS = 5000
const ACTIONS = new Set(['status', 'setup', 'unlock', 'lock', 'set-recovery', 'recover'])

class HttpError extends Error {
  constructor(status, code) {
    super(code)
    this.status = status
    this.code = code
  }
}

function sendJson(res, status, payload, extraHeaders = {}) {
  if (res.writableEnded) return
  const body = JSON.stringify(payload)
  res.writeHead(status, {
    'cache-control': 'no-store',
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'referrer-policy': 'no-referrer',
    'x-content-type-options': 'nosniff',
    ...extraHeaders,
  })
  res.end(body)
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    const contentType = String(req.headers['content-type'] ?? '').split(';', 1)[0].trim().toLowerCase()
    if (contentType !== 'application/json') {
      req.resume()
      reject(new HttpError(415, 'UNSUPPORTED_MEDIA_TYPE'))
      return
    }
    const declared = Number(req.headers['content-length'])
    if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) {
      req.resume()
      reject(new HttpError(413, 'PAYLOAD_TOO_LARGE'))
      return
    }

    const chunks = []
    let size = 0
    let settled = false
    const finish = (callback, value) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      req.off('data', onData)
      req.off('end', onEnd)
      req.off('error', onError)
      callback(value)
    }
    const onData = (chunk) => {
      size += chunk.length
      if (size > MAX_BODY_BYTES) {
        req.resume()
        finish(reject, new HttpError(413, 'PAYLOAD_TOO_LARGE'))
        return
      }
      chunks.push(chunk)
    }
    const onEnd = () => {
      let value
      try {
        value = JSON.parse(Buffer.concat(chunks).toString('utf8'))
      } catch {
        finish(reject, new HttpError(400, 'INVALID_JSON'))
        return
      }
      if (typeof value !== 'object' || value === null || Array.isArray(value)) {
        finish(reject, new HttpError(400, 'INVALID_REQUEST'))
        return
      }
      finish(resolve, value)
    }
    const onError = () => finish(reject, new HttpError(400, 'INVALID_REQUEST'))
    const timer = setTimeout(() => {
      finish(reject, new HttpError(408, 'REQUEST_TIMEOUT'))
    }, BODY_TIMEOUT_MS)
    req.on('data', onData)
    req.on('end', onEnd)
    req.on('error', onError)
  })
}

function actionOf(url) {
  if (typeof url !== 'string') return null
  let pathname
  try {
    pathname = new URL(url, 'http://localhost').pathname
  } catch {
    return null
  }
  if (!pathname.startsWith(`${API_PREFIX}/`)) return null
  const action = pathname.slice(API_PREFIX.length + 1)
  return ACTIONS.has(action) ? action : null
}

/**
 * Build the Node HTTP handler for the gate's three POST actions.
 * WebServer admission (DSH browser login and same-origin checks) runs first.
 */
export function createGateRequestHandler(gate, { logger = console } = {}) {
  return async function handleGateRequest(req, res) {
    try {
      if (req.method !== 'POST') {
        req.resume()
        sendJson(res, 405, { ok: false, code: 'METHOD_NOT_ALLOWED' }, { allow: 'POST' })
        return
      }
      const action = actionOf(req.url)
      if (action === null) {
        req.resume()
        sendJson(res, 404, { ok: false, code: 'NOT_FOUND' })
        return
      }
      const body = await readJson(req)
      const token = typeof body.token === 'string' ? body.token : undefined
      let result
      if (action === 'status') result = await gate.status(token)
      else if (action === 'setup') result = await gate.setup(body.password, body.questionId, body.answer)
      else if (action === 'unlock') result = await gate.unlock(token, body.password)
      else if (action === 'lock') result = await gate.lock(token)
      else if (action === 'set-recovery') result = await gate.addRecovery(token, body.questionId, body.answer)
      else result = await gate.recover(body.answer, body.newPassword)
      sendJson(res, 200, result)
    } catch (error) {
      if (error instanceof HttpError) {
        sendJson(res, error.status, { ok: false, code: error.code }, error.status === 413 ? { connection: 'close' } : {})
        return
      }
      if (error instanceof GateError) {
        if (error.code === 'INVALID_REQUEST') {
          sendJson(res, 400, { ok: false, code: error.code })
        } else if (error.code === 'STATE_UNAVAILABLE') {
          sendJson(res, 503, { ok: false, code: error.code })
        } else {
          sendJson(res, 500, { ok: false, code: 'INTERNAL_ERROR' })
        }
        return
      }
      try {
        logger.error('[local-password-gate] request failed:', error instanceof Error ? error.message : 'unknown error')
      } catch {
        // Logging must not turn a contained request failure into a Host failure.
      }
      sendJson(res, 500, { ok: false, code: 'INTERNAL_ERROR' })
    }
  }
}

export const POLICY = Object.freeze({ maxFailedAttempts: MAX_FAILED_ATTEMPTS, lockDurationMs: LOCK_DURATION_MS })
