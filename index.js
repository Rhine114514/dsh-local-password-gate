import Schema from '@deepseek-ai/schemastery'
import { createPasswordGate, migrateLegacyStateFile, resolveStateFile } from './gate-core.js'
import { DEFAULT_IDLE_TIMEOUT_MINUTES, MAX_IDLE_TIMEOUT_MINUTES, MIN_IDLE_TIMEOUT_MINUTES } from './policy.js'
import { API_PREFIX, createGateRequestHandler } from './route.js'

export const Config = Schema.object({
  idleTimeoutMinutes: Schema.number()
    .step(1)
    .min(MIN_IDLE_TIMEOUT_MINUTES)
    .max(MAX_IDLE_TIMEOUT_MINUTES)
    .default(DEFAULT_IDLE_TIMEOUT_MINUTES)
    .description('连续无操作自动锁定的时间（分钟），默认 5，可设 1–1440。 Idle auto-lock time in minutes (default 5, range 1–1440).')
    .volatile(),
})

export const inject = ['webServer']

/** Host half: owns the password hash, cooldown, and unlock sessions. */
export function apply(ctx, config) {
  const profileDir = ctx.get('profileContext')?.dir
  const stateFile = resolveStateFile(process.env, profileDir)
  migrateLegacyStateFile(stateFile, process.env)

  function idleTimeoutMinutes() {
    let raw
    try {
      raw = config?.idleTimeoutMinutes?.get?.() ?? config?.idleTimeoutMinutes
    } catch {
      raw = undefined
    }
    const minutes = Number(raw)
    return Number.isInteger(minutes) && minutes >= MIN_IDLE_TIMEOUT_MINUTES && minutes <= MAX_IDLE_TIMEOUT_MINUTES
      ? minutes
      : DEFAULT_IDLE_TIMEOUT_MINUTES
  }

  const gate = createPasswordGate({ stateFile, getIdleTimeoutMinutes: idleTimeoutMinutes })
  const handler = createGateRequestHandler(gate)
  ctx.effect(() => ctx.webServer.register({
    kind: 'prefix',
    path: API_PREFIX,
    handler,
  }))
  ctx.effect(() => () => {
    void gate.close()
  })
  ctx.inject(['settings'], (settingsCtx) => {
    settingsCtx.effect(() => settingsCtx.settings.configure({ auto: false }, ctx.fiber))
  })
}
