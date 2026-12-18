window.__ModuleLoader__.load({
  id: '@local/local-password-gate',
  factory(require) {
    const React = require('react')
    const h = React.createElement
    const { useEffect, useRef, useState } = React

    const NAMESPACE = 'localPasswordGate'
    const TOKEN_KEY = 'local-password-gate.session-token.v1'
    const API_ROOT = 'local-password-gate/'
    const MIN_PASSWORD_LENGTH = 8
    const MAX_PASSWORD_LENGTH = 256
    const MAX_ANSWER_LENGTH = 256
    const MAX_ATTEMPTS = 3
    const REQUEST_TIMEOUT_MS = 12000
    const DEFAULT_IDLE_TIMEOUT_MINUTES = 5
    const MIN_IDLE_TIMEOUT_MINUTES = 1
    const MAX_IDLE_TIMEOUT_MINUTES = 1440
    const ROW_CONFIG_KEY = '@local/local-password-gate#local-password-gate'

    let configuredIdleTimeoutMinutes = DEFAULT_IDLE_TIMEOUT_MINUTES
    const idleTimeoutListeners = new Set()

    function readIdleTimeoutMinutes() {
      return configuredIdleTimeoutMinutes
    }

    function publishIdleTimeoutMinutes(value) {
      const minutes = Number(value)
      if (!Number.isInteger(minutes) || minutes < MIN_IDLE_TIMEOUT_MINUTES || minutes > MAX_IDLE_TIMEOUT_MINUTES) return
      if (configuredIdleTimeoutMinutes === minutes) return
      configuredIdleTimeoutMinutes = minutes
      for (const listener of [...idleTimeoutListeners]) {
        try { listener() } catch { /* one UI listener must not block the others */ }
      }
    }

    function subscribeIdleTimeout(listener) {
      idleTimeoutListeners.add(listener)
      return () => { idleTimeoutListeners.delete(listener) }
    }

    const PHASE = Object.freeze({
      checking: 'checking',
      setup: 'setup',
      unlock: 'unlock',
      recoverySetup: 'recoverySetup',
      forgot: 'forgot',
      unlocked: 'unlocked',
      error: 'error',
    })

    const QUESTIONS = [
      ['first-school', 'questionFirstSchool'],
      ['favorite-book', 'questionFavoriteBook'],
      ['childhood-pet', 'questionChildhoodPet'],
      ['birth-city', 'questionBirthCity'],
      ['favorite-food', 'questionFavoriteFood'],
    ]
    const QUESTION_KEY_BY_ID = Object.fromEntries(QUESTIONS)

    const DICTIONARY = {
      zh: {
        appLabel: 'DeepSeek Harness',
        titleChecking: '正在检查访问权限…',
        descChecking: '正在确认此窗口是否已解锁。',
        titleSetup: '设置进入密码',
        descSetup: '首次使用请先设置密码和密保问题。之后每次重新打开页面或启动应用，都需要验证。',
        titleUnlock: '输入密码',
        descUnlock: '此页面已锁定，请输入密码后继续使用。',
        titleRecoverySetup: '设置密保问题',
        descRecoverySetup: '当前密码已经验证。请选择一个只有你知道答案的问题，以后忘记密码时可以凭正确答案修改密码。',
        titleForgot: '通过密保问题修改密码',
        descForgot: '先回答密保问题，再设置新密码。新密码不能与之前的密码相同。',
        titleError: '暂时无法验证密码锁',
        descError: '密码锁服务没有响应。你的内容没有丢失，请重试；验证成功前此窗口会保持锁定。',
        descErrorState: '无法读取或保存密码锁的本地状态。请检查状态文件的权限，或按 README 修复、重置状态文件后再点击重试。此窗口保持锁定，不会自动重试。',
        descErrorAuth: 'DSH 的登录状态可能已失效。请重新登录或重新打开 DSH 后再点击重试。',
        labelPassword: '密码',
        labelConfirm: '确认密码',
        labelNewPassword: '新密码',
        labelQuestion: '密保问题',
        labelAnswer: '密保答案',
        placeholderQuestion: '请选择一个问题',
        questionFirstSchool: '你的第一所学校叫什么名字？',
        questionFavoriteBook: '你最喜欢的一本书是什么？',
        questionChildhoodPet: '你童年时养过的第一只宠物叫什么名字？',
        questionBirthCity: '你出生在哪座城市？',
        questionFavoriteFood: '你最喜欢的一道菜是什么？',
        hintSetup: '密码至少 8 个字符，只保存在这台设备上。请牢记密码和密保答案。',
        hintRecoverySetup: '答案不区分大小写；保存后即可进入。',
        noticeLockExpired: '锁定已结束，可以再次尝试。',
        noticeRecoveryMissing: '当前还没有设置密保问题；这次解锁后需要先补充设置。',
        errorEmpty: '请输入密码。',
        errorBlank: '密码不能只包含空格。',
        errorShort: '密码至少需要 8 个字符。',
        errorMismatch: '两次输入的密码不一致，请重新输入。',
        errorWrong: '密码错误。还可尝试 {remaining} 次。',
        errorWrongAnswer: '密保答案不正确。还可尝试 {remaining} 次。',
        errorSamePassword: '新密码不能与之前的密码相同！',
        errorAnswerEmpty: '请输入密保答案。',
        errorChooseQuestion: '请选择一个密保问题。',
        errorSessionExpired: '验证会话已过期，请重新输入当前密码。',
        errorRecoveryUnavailable: '尚未设置密保问题，暂时不能通过回答问题找回密码。',
        errorLocked: '已连续输错 3 次，锁定 5 分钟。请在倒计时结束后重试。',
        errorGeneric: '操作未成功，请重试。',
        retryAfter: '请在 {time} 后重试。',
        actionSetup: '设置并进入',
        actionUnlock: '解锁',
        actionForgot: '忘记密码？',
        actionBackToUnlock: '返回输入密码',
        actionSaveRecovery: '保存并进入',
        actionRecover: '验证并修改密码',
        actionLocked: '暂时锁定',
        actionRetry: '重试',
        actionWorking: '正在验证…',
        actionSetupWorking: '正在保存…',
        settingsLabel: '无操作自动锁定时间',
        settingsHelp: '连续无操作达到该时长后自动锁定。默认 5 分钟，可设置 1–1440 分钟。',
        settingsUnit: '分钟',
        settingsSave: '保存',
        settingsSaving: '正在保存…',
        settingsSaved: '已保存。连续无操作达到 {minutes} 分钟后会自动锁定。',
        settingsInvalid: '请输入 1–1440 之间的整数分钟。',
        settingsRejected: '保存失败，请重试。',
        settingsUnavailable: '现在无法修改此设置。',
        settingsLoading: '正在读取设置…',
        settingsReadOnly: '当前设置文档为只读。',
        settingsSummary: '无操作 {minutes} 分钟后自动锁定',
      },
      en: {
        appLabel: 'DeepSeek Harness',
        titleChecking: 'Checking your access…',
        descChecking: 'Confirming whether this window is unlocked.',
        titleSetup: 'Set an entry password',
        descSetup: 'Set a password and a recovery question on first use. After that, every reopened page or app launch requires verification.',
        titleUnlock: 'Enter your password',
        descUnlock: 'This page is locked. Enter your password to continue.',
        titleRecoverySetup: 'Set a recovery question',
        descRecoverySetup: 'Your current password is verified. Choose a question only you know the answer to, so you can change a forgotten password later.',
        titleForgot: 'Change password with your recovery question',
        descForgot: 'Answer your recovery question, then set a new password. The new password must differ from the previous one.',
        titleError: 'Can’t verify the password lock',
        descError: 'The password lock service didn’t respond. Nothing was lost; retry. This window stays locked until verification succeeds.',
        descErrorState: 'The password lock couldn’t read or write its local state. Check the state file’s permissions, or repair/reset it as described in the README, then retry. This window stays locked and never retries automatically.',
        descErrorAuth: 'Your DSH sign-in may have expired. Sign in again or reopen DSH, then retry.',
        labelPassword: 'Password',
        labelConfirm: 'Confirm password',
        labelNewPassword: 'New password',
        labelQuestion: 'Recovery question',
        labelAnswer: 'Recovery answer',
        placeholderQuestion: 'Choose a question',
        questionFirstSchool: 'What was the name of your first school?',
        questionFavoriteBook: 'What is your favorite book?',
        questionChildhoodPet: 'What was the name of your first pet?',
        questionBirthCity: 'In which city were you born?',
        questionFavoriteFood: 'What is your favorite dish?',
        hintSetup: 'At least 8 characters, stored only on this device. Remember your password and recovery answer.',
        hintRecoverySetup: 'Answers ignore case and extra spaces. Save to continue.',
        noticeLockExpired: 'The lock has ended. You can try again.',
        noticeRecoveryMissing: 'No recovery question is set yet; you will set one after this unlock.',
        errorEmpty: 'Enter your password.',
        errorBlank: 'The password can’t be only spaces.',
        errorShort: 'Use at least 8 characters.',
        errorMismatch: 'The passwords don’t match. Try again.',
        errorWrong: 'Incorrect password. You have {remaining} attempts left.',
        errorWrongAnswer: 'Incorrect recovery answer. You have {remaining} attempts left.',
        errorSamePassword: 'The new password cannot be the same as the previous one!',
        errorAnswerEmpty: 'Enter your recovery answer.',
        errorChooseQuestion: 'Choose a recovery question.',
        errorSessionExpired: 'The verification session expired. Enter your current password again.',
        errorRecoveryUnavailable: 'No recovery question is set, so password recovery is unavailable.',
        errorLocked: 'Three wrong attempts in a row. Entry is locked for 5 minutes; try again after the countdown.',
        errorGeneric: 'That didn’t work. Please try again.',
        retryAfter: 'Try again in {time}.',
        actionSetup: 'Set password and enter',
        actionUnlock: 'Unlock',
        actionForgot: 'Forgot password?',
        actionBackToUnlock: 'Back to password',
        actionSaveRecovery: 'Save and enter',
        actionRecover: 'Verify and change password',
        actionLocked: 'Temporarily locked',
        actionRetry: 'Retry',
        actionWorking: 'Verifying…',
        actionSetupWorking: 'Saving…',
        settingsLabel: 'Idle auto-lock time',
        settingsHelp: 'Lock automatically after this many minutes without activity. Default 5; allowed range 1–1440.',
        settingsUnit: 'minutes',
        settingsSave: 'Save',
        settingsSaving: 'Saving…',
        settingsSaved: 'Saved. The page will lock after {minutes} minutes without activity.',
        settingsInvalid: 'Enter a whole number of minutes from 1 to 1440.',
        settingsRejected: 'Couldn’t save. Try again.',
        settingsUnavailable: 'This setting can’t be changed right now.',
        settingsLoading: 'Loading setting…',
        settingsReadOnly: 'The settings document is read-only.',
        settingsSummary: 'Auto-locks after {minutes} minutes without activity',
      },
    }

    const CSS = [
      '.lpg-dialog{padding:0;margin:auto;width:min(420px,calc(100vw - 32px));max-width:420px;max-height:calc(100vh - 32px);overflow:auto;border:1px solid var(--dsw-alias-border-l1);border-radius:16px;background:var(--dsw-alias-bg-layer-1);color:var(--dsw-alias-label-primary);font-family:inherit;font-size:14px;line-height:1.5}',
      '.lpg-dialog::backdrop{background:var(--dsw-alias-bg-base);backdrop-filter:blur(16px)}',
      '.lpg-card{padding:28px 28px 24px}',
      '.lpg-icon{display:grid;place-items:center;width:44px;height:44px;margin-bottom:18px;border-radius:12px;background:color-mix(in srgb,var(--dsw-alias-brand-primary) 14%,transparent);color:var(--dsw-alias-brand-primary)}',
      '.lpg-icon svg{display:block;width:24px;height:24px}',
      '.lpg-kicker{margin:0 0 6px;color:var(--dsw-alias-label-secondary);font-size:11px;font-weight:650;letter-spacing:.08em;line-height:1.4;text-transform:uppercase}',
      '.lpg-title{margin:0 0 8px;color:var(--dsw-alias-label-primary);font-size:22px;font-weight:650;letter-spacing:-.01em;line-height:1.3;text-wrap:balance}',
      '.lpg-desc{margin:0 0 20px;color:var(--dsw-alias-label-secondary)}',
      '.lpg-form{display:flex;flex-direction:column;gap:14px}',
      '.lpg-fields{display:flex;flex-direction:column;gap:12px}',
      '.lpg-field{display:flex;flex-direction:column;gap:6px}',
      '.lpg-label{font-size:13px;font-weight:550}',
      '.lpg-input{box-sizing:border-box;width:100%;height:38px;padding:0 11px;border:1px solid var(--dsw-alias-border-l2);border-radius:9px;background:var(--dsw-alias-bg-layer-2);color:var(--dsw-alias-label-primary);font:inherit;outline:none}',
      '.lpg-select{padding-right:8px;cursor:pointer}',
      '.lpg-question{margin:0;padding:10px 12px;border:1px solid var(--dsw-alias-border-l1);border-radius:9px;background:var(--dsw-alias-bg-layer-2);color:var(--dsw-alias-label-primary);font-weight:550}',
      '.lpg-input:focus-visible{border-color:var(--dsw-alias-brand-primary);box-shadow:0 0 0 3px color-mix(in srgb,var(--dsw-alias-brand-primary) 22%,transparent)}',
      '.lpg-input[aria-invalid="true"]{border-color:var(--dsw-alias-state-error-primary)}',
      '.lpg-input:disabled{opacity:.55;cursor:not-allowed}',
      '.lpg-input::placeholder{color:var(--dsw-alias-label-secondary);opacity:.82}',
      '.lpg-hint{margin:0;color:var(--dsw-alias-label-secondary);font-size:12px;line-height:1.5}',
      '.lpg-notice{margin:0;padding:10px 12px;border:1px solid var(--dsw-alias-border-l1);border-radius:9px;font-size:13px;line-height:1.5}',
      '.lpg-notice-error{border-color:color-mix(in srgb,var(--dsw-alias-state-error-primary) 34%,transparent);background:color-mix(in srgb,var(--dsw-alias-state-error-primary) 8%,transparent);color:var(--dsw-alias-label-primary)}',
      '.lpg-notice-info{border-color:var(--dsw-alias-border-l1);background:var(--dsw-alias-bg-layer-2);color:var(--dsw-alias-label-secondary)}',
      '.lpg-countdown{margin:0;color:var(--dsw-alias-label-primary);font-size:12px;font-weight:600;font-variant-numeric:tabular-nums}',
      '.lpg-button{box-sizing:border-box;width:100%;height:38px;margin-top:2px;padding:0 14px;border:1px solid transparent;border-radius:9px;background:var(--dsw-alias-brand-primary);color:var(--dsw-alias-bg-base);font:inherit;font-weight:600;cursor:pointer}',
      '.lpg-button:hover:not(:disabled){filter:brightness(.96)}',
      '.lpg-button:focus-visible{outline:2px solid var(--dsw-alias-brand-primary);outline-offset:2px}',
      '.lpg-button:disabled{opacity:.5;cursor:not-allowed}',
      '.lpg-secondary{align-self:center;margin-top:1px;padding:2px 6px;border:0;border-radius:6px;background:transparent;color:var(--dsw-alias-brand-primary);font:inherit;font-size:13px;font-weight:550;text-decoration:underline;text-underline-offset:2px;cursor:pointer}',
      '.lpg-secondary:hover:not(:disabled){text-decoration-thickness:2px}',
      '.lpg-secondary:focus-visible{outline:2px solid var(--dsw-alias-brand-primary);outline-offset:2px}',
      '.lpg-secondary:disabled{opacity:.5;cursor:not-allowed}',
      '.lpg-config{display:flex;flex-direction:column;gap:12px}',
      '.lpg-config-row{display:flex;align-items:flex-start;justify-content:space-between;gap:24px;flex-wrap:wrap}',
      '.lpg-config-copy{flex:1 1 260px;min-width:0}',
      '.lpg-config-label{display:block;margin:0 0 4px;color:var(--dsw-alias-label-primary);font-size:14px;font-weight:600}',
      '.lpg-config-help{margin:0;color:var(--dsw-alias-label-secondary);font-size:12px;line-height:1.55}',
      '.lpg-config-control{display:flex;align-items:center;gap:8px;flex:0 0 auto}',
      '.lpg-config-input{box-sizing:border-box;width:96px;height:36px;padding:0 10px;border:1px solid var(--dsw-alias-border-l2);border-radius:9px;background:var(--dsw-alias-bg-layer-2);color:var(--dsw-alias-label-primary);font:inherit;outline:none}',
      '.lpg-config-input:focus-visible{border-color:var(--dsw-alias-brand-primary);box-shadow:0 0 0 3px color-mix(in srgb,var(--dsw-alias-brand-primary) 22%,transparent)}',
      '.lpg-config-input[aria-invalid="true"]{border-color:var(--dsw-alias-state-error-primary)}',
      '.lpg-config-input:disabled{opacity:.55;cursor:not-allowed}',
      '.lpg-config-unit{color:var(--dsw-alias-label-secondary);font-size:13px}',
      '.lpg-config-actions{display:flex;align-items:center;gap:12px;flex-wrap:wrap}',
      '.lpg-config-save{box-sizing:border-box;height:34px;padding:0 16px;border:1px solid transparent;border-radius:9px;background:var(--dsw-alias-brand-primary);color:var(--dsw-alias-bg-base);font:inherit;font-size:13px;font-weight:600;cursor:pointer}',
      '.lpg-config-save:hover:not(:disabled){filter:brightness(.96)}',
      '.lpg-config-save:focus-visible{outline:2px solid var(--dsw-alias-brand-primary);outline-offset:2px}',
      '.lpg-config-save:disabled{opacity:.5;cursor:not-allowed}',
      '.lpg-config-feedback{margin:0;color:var(--dsw-alias-label-primary);font-size:12px;line-height:1.5}',
      '.lpg-config-status{margin:0;color:var(--dsw-alias-label-secondary);font-size:13px}',
      '@media (max-width:480px){.lpg-card{padding:24px 20px 20px}.lpg-title{font-size:20px}}',
      '@media (prefers-reduced-motion:no-preference){.lpg-dialog[open]{animation:lpg-in .16s ease-out}@keyframes lpg-in{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:translateY(0)}}}',
    ].join('\n')

    function readToken() {
      try {
        return window.sessionStorage.getItem(TOKEN_KEY) || undefined
      } catch {
        return undefined
      }
    }

    function writeStoredToken(token) {
      try {
        window.sessionStorage.setItem(TOKEN_KEY, token)
      } catch {
        // The current window still works; a reload will simply ask again.
      }
    }

    function removeStoredToken() {
      try {
        window.sessionStorage.removeItem(TOKEN_KEY)
      } catch {
        // Storage may be unavailable; no token was persisted in that case.
      }
    }

    function apiPath(action) {
      const relative = API_ROOT + action
      if (typeof document === 'undefined') return '/' + relative
      return new URL(relative, document.baseURI).pathname
    }

    class GateRequestError extends Error {
      constructor(message, status, code) {
        super(message)
        this.name = 'GateRequestError'
        this.status = status
        this.code = code
      }
    }

    async function request(action, payload, options = {}) {
      const controller = new AbortController()
      const timeout = window.setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS)
      try {
        const response = await window.fetch(apiPath(action), {
          method: 'POST',
          credentials: 'same-origin',
          cache: 'no-store',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(payload || {}),
          signal: controller.signal,
          ...(options.keepalive === true ? { keepalive: true } : {}),
        })
        if (!response.ok) {
          let code
          try {
            const failure = await response.json()
            if (failure && typeof failure.code === 'string') code = failure.code
          } catch {
            // The status code still tells the caller what kind of failure this is.
          }
          throw new GateRequestError('password gate request failed', response.status, code)
        }
        const data = await response.json()
        if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('password gate returned an invalid response')
        return data
      } finally {
        window.clearTimeout(timeout)
      }
    }

    function forgetHostSession(token) {
      if (typeof token !== 'string' || token.length === 0) return
      void request('lock', { token }, { keepalive: true }).catch(() => {})
    }

    function formatCountdown(milliseconds) {
      const totalSeconds = Math.max(0, Math.ceil(milliseconds / 1000))
      const minutes = Math.floor(totalSeconds / 60)
      const seconds = totalSeconds % 60
      return String(minutes).padStart(2, '0') + ':' + String(seconds).padStart(2, '0')
    }

    function LockGlyph() {
      return h('svg', {
        viewBox: '0 0 24 24',
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: 1.8,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        'aria-hidden': true,
      },
      h('rect', { x: 5, y: 10, width: 14, height: 10, rx: 2.5 }),
      h('path', { d: 'M8 10V7a4 4 0 0 1 8 0v3' }),
      h('circle', { cx: 12, cy: 15, r: 1.3, fill: 'currentColor', stroke: 'none' }))
    }

    function GateView(props) {
      const t = props.t
      const subscribe = props.subscribe
      const [, setLocaleRevision] = useState(0)
      const [phase, setPhase] = useState(PHASE.checking)
      const [password, setPassword] = useState('')
      const [confirmation, setConfirmation] = useState('')
      const [questionId, setQuestionId] = useState('')
      const [answer, setAnswer] = useState('')
      const [recoveryQuestionId, setRecoveryQuestionId] = useState(null)
      const [notice, setNotice] = useState(null)
      const [remainingAttempts, setRemainingAttempts] = useState(MAX_ATTEMPTS)
      const [lockDeadline, setLockDeadline] = useState(0)
      const [clock, setClock] = useState(Date.now())
      const [busy, setBusy] = useState(false)
      const [errorKind, setErrorKind] = useState('network')
      const [idleTimeoutMinutes, setIdleTimeoutMinutes] = useState(readIdleTimeoutMinutes())
      const dialogRef = useRef(null)
      const passwordRef = useRef(null)
      const confirmRef = useRef(null)
      const questionRef = useRef(null)
      const answerRef = useRef(null)
      const aliveRef = useRef(true)
      const lockEpochRef = useRef(0)
      const phaseRef = useRef(phase)
      const tokenRef = useRef(readToken())

      function changePhase(next) {
        phaseRef.current = next
        setPhase(next)
      }

      function storeSessionToken(token) {
        tokenRef.current = token
        writeStoredToken(token)
      }

      function clearSessionToken() {
        tokenRef.current = undefined
        removeStoredToken()
      }

      useEffect(() => {
        aliveRef.current = true
        return () => { aliveRef.current = false }
      }, [])

      useEffect(() => subscribe(() => { setLocaleRevision(value => value + 1) }), [subscribe])
      useEffect(() => subscribeIdleTimeout(() => { setIdleTimeoutMinutes(readIdleTimeoutMinutes()) }), [])

      const dialogVisible = phase !== PHASE.unlocked
      useEffect(() => {
        if (!dialogVisible) return undefined
        const dialog = dialogRef.current
        if (!dialog) return undefined
        if (!dialog.open) {
          try {
            if (typeof dialog.showModal === 'function') dialog.showModal()
            else dialog.setAttribute('open', '')
          } catch (error) {
            console.error('[local-password-gate] could not open modal dialog', error)
            dialog.setAttribute('open', '')
          }
        }
        return () => {
          if (dialog.open) {
            try { dialog.close() } catch { /* already detached */ }
          }
        }
      }, [dialogVisible])

      const lockRemainingMs = lockDeadline > 0 ? Math.max(0, lockDeadline - clock) : 0
      const lockActive = lockRemainingMs > 0

      useEffect(() => {
        if (lockDeadline <= 0) return undefined
        setClock(Date.now())
        const timer = window.setInterval(() => {
          const now = Date.now()
          setClock(now)
          if (now >= lockDeadline) window.clearInterval(timer)
        }, 500)
        return () => window.clearInterval(timer)
      }, [lockDeadline])

      useEffect(() => {
        if (phase !== PHASE.unlocked) return undefined
        const timeoutMs = Math.max(MIN_IDLE_TIMEOUT_MINUTES, idleTimeoutMinutes) * 60 * 1000
        let lastActivity = window.performance.now()

        function markActivity(event) {
          const now = window.performance.now()
          if (now - lastActivity >= timeoutMs) {
            if (event) {
              if (typeof event.stopPropagation === 'function') event.stopPropagation()
              if (event.cancelable && event.type !== 'pointermove' && event.type !== 'wheel'
                && typeof event.preventDefault === 'function') event.preventDefault()
            }
            lockForIdle()
            return
          }
          lastActivity = now
        }

        function lockForIdle() {
          if (phaseRef.current !== PHASE.unlocked) return
          lockEpochRef.current += 1
          const token = tokenRef.current
          clearSessionToken()
          setPassword('')
          setConfirmation('')
          setQuestionId('')
          setAnswer('')
          setNotice(null)
          setBusy(false)
          changePhase(PHASE.unlock)
          if (token !== undefined) forgetHostSession(token)
        }

        function checkIdle() {
          if (phaseRef.current !== PHASE.unlocked) return
          if (window.performance.now() - lastActivity >= timeoutMs) lockForIdle()
        }

        function onVisibilityForIdle() {
          if (document.visibilityState === 'visible') checkIdle()
        }

        const activityEvents = ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart']
        for (const eventName of activityEvents) {
          window.addEventListener(eventName, markActivity, {
            capture: true,
            passive: eventName === 'pointermove' || eventName === 'wheel',
          })
        }
        document.addEventListener('visibilitychange', onVisibilityForIdle)
        const timer = window.setInterval(checkIdle, 1000)
        return () => {
          for (const eventName of activityEvents) window.removeEventListener(eventName, markActivity, true)
          document.removeEventListener('visibilitychange', onVisibilityForIdle)
          window.clearInterval(timer)
        }
      }, [phase, idleTimeoutMinutes])

      useEffect(() => {
        if ((phase === PHASE.unlock || phase === PHASE.forgot) && notice?.code === 'locked' && !lockActive && !busy) {
          setNotice({ tone: 'info', code: 'lockExpired' })
        }
      }, [phase, notice, lockActive, busy])

      useEffect(() => {
        if (busy) return
        const code = notice?.code
        function focusAndSelect(ref) {
          if (!ref.current) return
          ref.current.focus()
          if (typeof ref.current.select === 'function') ref.current.select()
        }
        if (phase === PHASE.setup) {
          if (code === 'mismatch') focusAndSelect(confirmRef)
          else if (code === 'chooseQuestion' && !questionId) { if (questionRef.current) questionRef.current.focus() }
          else if (code === 'answerEmpty') { if (answerRef.current) answerRef.current.focus() }
          else if (passwordRef.current) passwordRef.current.focus()
        } else if (phase === PHASE.unlock) {
          if (!lockActive && passwordRef.current) passwordRef.current.focus()
        } else if (phase === PHASE.recoverySetup) {
          if (code === 'answerEmpty' || (questionId && code !== 'chooseQuestion')) { if (answerRef.current) answerRef.current.focus() }
          else if (questionRef.current) questionRef.current.focus()
        } else if (phase === PHASE.forgot) {
          if (lockActive) return
          if (code === 'answerEmpty' || code === 'wrongAnswer' || code === 'recoveryUnavailable') {
            if (answerRef.current) answerRef.current.focus()
          } else if (code === 'mismatch') {
            focusAndSelect(confirmRef)
          } else if (code === 'short' || code === 'blank' || code === 'empty') {
            if (passwordRef.current) passwordRef.current.focus()
          } else if (code === 'samePassword') {
            focusAndSelect(passwordRef)
          } else if (answerRef.current) answerRef.current.focus()
        }
      }, [phase, busy, lockActive, notice])

      function failToError(error, where) {
        console.error('[local-password-gate] ' + where + ' failed', error)
        if (!aliveRef.current) return
        setErrorKind(
          error instanceof GateRequestError && error.code === 'STATE_UNAVAILABLE'
            ? 'state'
            : error instanceof GateRequestError && error.status === 401
              ? 'auth'
              : 'network',
        )
        changePhase(PHASE.error)
      }

      function setLockInfo(data, withNotice) {
        if (typeof data.remainingAttempts === 'number') setRemainingAttempts(data.remainingAttempts)
        const remainingMs = Math.max(0, Number(data.lockRemainingMs) || 0)
        if (remainingMs > 0) {
          setLockDeadline(Date.now() + remainingMs)
          if (withNotice) setNotice({ tone: 'error', code: 'locked' })
        } else {
          setLockDeadline(0)
          if (withNotice) setNotice(null)
        }
      }

      function applyStatus(data) {
        adoptServerTimeout(data)
        if (typeof data.remainingAttempts === 'number') setRemainingAttempts(data.remainingAttempts)
        const nextQuestionId = typeof data.recoveryQuestionId === 'string' ? data.recoveryQuestionId : null
        setRecoveryQuestionId(nextQuestionId)
        if (data.unlocked === true) {
          setPassword('')
          setConfirmation('')
          setAnswer('')
          setQuestionId('')
          setNotice(null)
          setLockDeadline(0)
          changePhase(PHASE.unlocked)
          return
        }
        if (data.recoveryPending === true) {
          setPassword('')
          setConfirmation('')
          setAnswer('')
          setQuestionId('')
          setNotice(null)
          changePhase(PHASE.recoverySetup)
          return
        }
        if (data.configured === false) {
          clearSessionToken()
          setPassword('')
          setConfirmation('')
          setAnswer('')
          setQuestionId('')
          setNotice(null)
          setLockDeadline(0)
          changePhase(PHASE.setup)
          return
        }
        clearSessionToken()
        changePhase(PHASE.unlock)
        setPassword('')
        setConfirmation('')
        setQuestionId('')
        setAnswer('')
        const remainingMs = Math.max(0, Number(data.lockRemainingMs) || 0)
        if (remainingMs > 0) {
          setLockDeadline(Date.now() + remainingMs)
          setNotice({ tone: 'error', code: 'locked' })
        } else {
          setLockDeadline(0)
          setNotice(nextQuestionId === null ? { tone: 'info', code: 'recoveryMissing' } : null)
        }
      }

      function adoptServerTimeout(data) {
        if (data && typeof data.idleTimeoutMinutes === 'number') publishIdleTimeoutMinutes(data.idleTimeoutMinutes)
      }

      async function refreshStatus() {
        if (!aliveRef.current) return
        const epoch = lockEpochRef.current
        changePhase(PHASE.checking)
        setNotice(null)
        setPassword('')
        setConfirmation('')
        setQuestionId('')
        setAnswer('')
        try {
          const data = await request('status', { token: tokenRef.current })
          if (!aliveRef.current || epoch !== lockEpochRef.current) return
          if (data.ok !== true) throw new Error('password gate status failed')
          applyStatus(data)
        } catch (error) {
          if (epoch === lockEpochRef.current) failToError(error, 'status check')
        }
      }

      useEffect(() => { void refreshStatus() }, [])

      function showNotice(next) {
        setNotice(next)
      }

      function ignoreStaleToken(data, epoch) {
        if (!data || data.ok !== true || typeof data.token !== 'string') return
        if (epoch === lockEpochRef.current) return
        forgetHostSession(data.token)
      }

      async function submitSetup(event) {
        event.preventDefault()
        if (busy) return
        if (password.length === 0) {
          showNotice({ tone: 'error', code: 'empty' })
          return
        }
        if (password.trim().length === 0) {
          showNotice({ tone: 'error', code: 'blank' })
          return
        }
        if (password.length < MIN_PASSWORD_LENGTH) {
          showNotice({ tone: 'error', code: 'short' })
          return
        }
        if (password !== confirmation) {
          showNotice({ tone: 'error', code: 'mismatch' })
          return
        }
        if (questionId === '') {
          showNotice({ tone: 'error', code: 'chooseQuestion' })
          return
        }
        if (answer.trim().length === 0) {
          showNotice({ tone: 'error', code: 'answerEmpty' })
          return
        }
        const epoch = lockEpochRef.current
        setBusy(true)
        setNotice(null)
        try {
          const data = await request('setup', { password, questionId, answer })
          if (!aliveRef.current) return
          if (epoch !== lockEpochRef.current) {
            ignoreStaleToken(data, epoch)
            return
          }
          adoptServerTimeout(data)
          if (data.ok === true && typeof data.token === 'string') {
            storeSessionToken(data.token)
            setRecoveryQuestionId(typeof data.recoveryQuestionId === 'string' ? data.recoveryQuestionId : questionId)
            setPassword('')
            setConfirmation('')
            setAnswer('')
            setQuestionId('')
            setNotice(null)
            setLockDeadline(0)
            changePhase(PHASE.unlocked)
            return
          }
          if (data.code === 'ALREADY_CONFIGURED') {
            setBusy(false)
            await refreshStatus()
            return
          }
          if (data.code === 'WEAK_PASSWORD') showNotice({ tone: 'error', code: 'short' })
          else if (data.code === 'INVALID_SECURITY_QUESTION') showNotice({ tone: 'error', code: 'chooseQuestion' })
          else if (data.code === 'INVALID_RECOVERY_ANSWER') showNotice({ tone: 'error', code: 'answerEmpty' })
          else showNotice({ tone: 'error', code: 'generic' })
        } catch (error) {
          if (epoch === lockEpochRef.current) failToError(error, 'setup')
        } finally {
          if (aliveRef.current && epoch === lockEpochRef.current) setBusy(false)
        }
      }

      async function submitUnlock(event) {
        event.preventDefault()
        if (busy || lockActive) return
        if (password.length === 0) {
          showNotice({ tone: 'error', code: 'empty' })
          return
        }
        const epoch = lockEpochRef.current
        setBusy(true)
        setNotice(null)
        try {
          const data = await request('unlock', { password })
          if (!aliveRef.current) return
          if (epoch !== lockEpochRef.current) {
            ignoreStaleToken(data, epoch)
            return
          }
          adoptServerTimeout(data)
          if (typeof data.remainingAttempts === 'number') setRemainingAttempts(data.remainingAttempts)
          if (data.ok === true && typeof data.token === 'string') {
            storeSessionToken(data.token)
            setPassword('')
            setConfirmation('')
            setLockDeadline(0)
            setNotice(null)
            if (data.recoveryRequired === true || data.unlocked !== true) {
              setRecoveryQuestionId(null)
              setQuestionId('')
              setAnswer('')
              changePhase(PHASE.recoverySetup)
            } else {
              setRecoveryQuestionId(typeof data.recoveryQuestionId === 'string' ? data.recoveryQuestionId : recoveryQuestionId)
              changePhase(PHASE.unlocked)
            }
            return
          }
          if (data.code === 'NOT_CONFIGURED') {
            setPassword('')
            setNotice(null)
            setLockDeadline(0)
            changePhase(PHASE.setup)
            return
          }
          if (data.code === 'LOCKED' || (Number(data.lockRemainingMs) || 0) > 0) {
            setPassword('')
            setLockInfo(data, true)
            setNotice({ tone: 'error', code: 'locked' })
            return
          }
          if (data.code === 'WRONG_PASSWORD') {
            setPassword('')
            setLockDeadline(0)
            setNotice({ tone: 'error', code: 'wrong', remaining: data.remainingAttempts })
            return
          }
          setNotice({ tone: 'error', code: 'generic' })
        } catch (error) {
          if (epoch === lockEpochRef.current) failToError(error, 'unlock')
        } finally {
          if (aliveRef.current && epoch === lockEpochRef.current) setBusy(false)
        }
      }

      function openForgot() {
        if (busy) return
        if (!recoveryQuestionId) {
          setNotice({ tone: 'info', code: 'recoveryUnavailable' })
          return
        }
        lockEpochRef.current += 1
        setPassword('')
        setConfirmation('')
        setQuestionId('')
        setAnswer('')
        setNotice(null)
        changePhase(PHASE.forgot)
      }

      function backToUnlock() {
        if (busy) return
        lockEpochRef.current += 1
        setPassword('')
        setConfirmation('')
        setQuestionId('')
        setAnswer('')
        setNotice(null)
        changePhase(PHASE.unlock)
      }

      async function submitRecoverySetup(event) {
        event.preventDefault()
        if (busy) return
        if (questionId === '') {
          showNotice({ tone: 'error', code: 'chooseQuestion' })
          return
        }
        if (answer.trim().length === 0) {
          showNotice({ tone: 'error', code: 'answerEmpty' })
          return
        }
        const epoch = lockEpochRef.current
        setBusy(true)
        setNotice(null)
        try {
          const data = await request('set-recovery', { token: tokenRef.current, questionId, answer })
          if (!aliveRef.current) return
          if (epoch !== lockEpochRef.current) {
            ignoreStaleToken(data, epoch)
            return
          }
          adoptServerTimeout(data)
          if (data.ok === true) {
            if (typeof data.token === 'string') storeSessionToken(data.token)
            setRecoveryQuestionId(typeof data.recoveryQuestionId === 'string' ? data.recoveryQuestionId : questionId)
            setQuestionId('')
            setAnswer('')
            if (data.unlocked === true) {
              setPassword('')
              setConfirmation('')
              setNotice(null)
              setLockDeadline(0)
              changePhase(PHASE.unlocked)
            } else {
              showNotice({ tone: 'error', code: 'generic' })
            }
            return
          }
          if (data.code === 'SESSION_EXPIRED' || data.code === 'NOT_CONFIGURED') {
            clearSessionToken()
            setPassword('')
            setConfirmation('')
            setAnswer('')
            setQuestionId('')
            setLockDeadline(0)
            setNotice({ tone: 'error', code: 'sessionExpired' })
            changePhase(PHASE.unlock)
            return
          }
          if (data.code === 'INVALID_SECURITY_QUESTION') showNotice({ tone: 'error', code: 'chooseQuestion' })
          else if (data.code === 'INVALID_RECOVERY_ANSWER') showNotice({ tone: 'error', code: 'answerEmpty' })
          else showNotice({ tone: 'error', code: 'generic' })
        } catch (error) {
          if (epoch === lockEpochRef.current) failToError(error, 'recovery setup')
        } finally {
          if (aliveRef.current && epoch === lockEpochRef.current) setBusy(false)
        }
      }

      async function submitForgot(event) {
        event.preventDefault()
        if (busy || lockActive) return
        if (answer.trim().length === 0) {
          showNotice({ tone: 'error', code: 'answerEmpty' })
          return
        }
        if (password.length === 0) {
          showNotice({ tone: 'error', code: 'empty' })
          return
        }
        if (password.trim().length === 0) {
          showNotice({ tone: 'error', code: 'blank' })
          return
        }
        if (password.length < MIN_PASSWORD_LENGTH) {
          showNotice({ tone: 'error', code: 'short' })
          return
        }
        if (password !== confirmation) {
          showNotice({ tone: 'error', code: 'mismatch' })
          return
        }
        const epoch = lockEpochRef.current
        setBusy(true)
        setNotice(null)
        try {
          const data = await request('recover', { answer, newPassword: password })
          if (!aliveRef.current) return
          if (epoch !== lockEpochRef.current) {
            ignoreStaleToken(data, epoch)
            return
          }
          adoptServerTimeout(data)
          if (typeof data.remainingAttempts === 'number') setRemainingAttempts(data.remainingAttempts)
          if (data.ok === true && typeof data.token === 'string') {
            storeSessionToken(data.token)
            setRecoveryQuestionId(typeof data.recoveryQuestionId === 'string' ? data.recoveryQuestionId : recoveryQuestionId)
            setPassword('')
            setConfirmation('')
            setAnswer('')
            setNotice(null)
            setLockDeadline(0)
            changePhase(PHASE.unlocked)
            return
          }
          if (data.code === 'LOCKED' || (Number(data.lockRemainingMs) || 0) > 0) {
            setPassword('')
            setConfirmation('')
            setAnswer('')
            setLockInfo(data, true)
            setNotice({ tone: 'error', code: 'locked' })
            return
          }
          if (data.code === 'WRONG_ANSWER') {
            setAnswer('')
            setLockDeadline(0)
            setNotice({ tone: 'error', code: 'wrongAnswer', remaining: data.remainingAttempts })
            return
          }
          if (data.code === 'SAME_PASSWORD') {
            setLockDeadline(0)
            setNotice({ tone: 'error', code: 'samePassword' })
            return
          }
          if (data.code === 'WEAK_PASSWORD') {
            showNotice({ tone: 'error', code: 'short' })
            return
          }
          if (data.code === 'INVALID_RECOVERY_ANSWER') {
            setAnswer('')
            showNotice({ tone: 'error', code: 'answerEmpty' })
            return
          }
          if (data.code === 'RECOVERY_NOT_CONFIGURED') {
            setRecoveryQuestionId(null)
            setAnswer('')
            setPassword('')
            setConfirmation('')
            setNotice({ tone: 'info', code: 'recoveryUnavailable' })
            changePhase(PHASE.unlock)
            return
          }
          setNotice({ tone: 'error', code: 'generic' })
        } catch (error) {
          if (epoch === lockEpochRef.current) failToError(error, 'password recovery')
        } finally {
          if (aliveRef.current && epoch === lockEpochRef.current) setBusy(false)
        }
      }

      if (phase === PHASE.unlocked) return null

      const isSetup = phase === PHASE.setup
      const isUnlock = phase === PHASE.unlock
      const isRecoverySetup = phase === PHASE.recoverySetup
      const isForgot = phase === PHASE.forgot
      const hasForm = isSetup || isUnlock || isRecoverySetup || isForgot
      const lockedHere = lockActive && (isUnlock || isForgot)

      let heading = ''
      let description = ''
      let actionLabel = ''
      let actionHandler = undefined
      let noticeText = ''
      let noticeTone = 'info'
      let disabled = busy
      let showRetry = false

      if (phase === PHASE.checking) {
        heading = t('titleChecking')
        description = t('descChecking')
        disabled = true
      } else if (phase === PHASE.error) {
        heading = t('titleError')
        description = t(errorKind === 'state' ? 'descErrorState' : errorKind === 'auth' ? 'descErrorAuth' : 'descError')
        showRetry = true
        actionLabel = t('actionRetry')
        actionHandler = () => { void refreshStatus() }
        disabled = false
      } else if (isSetup) {
        heading = t('titleSetup')
        description = t('descSetup')
        actionLabel = busy ? t('actionSetupWorking') : t('actionSetup')
        actionHandler = submitSetup
      } else if (isRecoverySetup) {
        heading = t('titleRecoverySetup')
        description = t('descRecoverySetup')
        actionLabel = busy ? t('actionSetupWorking') : t('actionSaveRecovery')
        actionHandler = submitRecoverySetup
      } else if (isForgot) {
        heading = t('titleForgot')
        description = t('descForgot')
        actionLabel = busy ? t('actionWorking') : lockActive ? t('actionLocked') : t('actionRecover')
        actionHandler = submitForgot
        disabled = busy || lockActive
      } else {
        heading = t('titleUnlock')
        description = t('descUnlock')
        actionLabel = busy ? t('actionWorking') : lockActive ? t('actionLocked') : t('actionUnlock')
        actionHandler = submitUnlock
        disabled = busy || lockActive
      }

      if (notice) {
        if (notice.code === 'lockExpired') { noticeText = t('noticeLockExpired'); noticeTone = 'info' }
        else if (notice.code === 'locked') {
          noticeText = lockActive ? t('errorLocked') : t('noticeLockExpired')
          noticeTone = lockActive ? 'error' : 'info'
        } else if (notice.code === 'wrong') {
          noticeText = t('errorWrong', { remaining: notice.remaining ?? remainingAttempts })
          noticeTone = 'error'
        } else if (notice.code === 'wrongAnswer') {
          noticeText = t('errorWrongAnswer', { remaining: notice.remaining ?? remainingAttempts })
          noticeTone = 'error'
        } else if (notice.code === 'samePassword') { noticeText = t('errorSamePassword'); noticeTone = 'error' }
        else if (notice.code === 'answerEmpty') { noticeText = t('errorAnswerEmpty'); noticeTone = 'error' }
        else if (notice.code === 'chooseQuestion') { noticeText = t('errorChooseQuestion'); noticeTone = 'error' }
        else if (notice.code === 'short') { noticeText = t('errorShort'); noticeTone = 'error' }
        else if (notice.code === 'blank') { noticeText = t('errorBlank'); noticeTone = 'error' }
        else if (notice.code === 'empty') { noticeText = t('errorEmpty'); noticeTone = 'error' }
        else if (notice.code === 'mismatch') { noticeText = t('errorMismatch'); noticeTone = 'error' }
        else if (notice.code === 'sessionExpired') { noticeText = t('errorSessionExpired'); noticeTone = 'error' }
        else if (notice.code === 'recoveryUnavailable') { noticeText = t('errorRecoveryUnavailable'); noticeTone = 'info' }
        else if (notice.code === 'recoveryMissing') { noticeText = t('noticeRecoveryMissing'); noticeTone = 'info' }
        else { noticeText = t('errorGeneric'); noticeTone = 'error' }
      }

      const icon = h('div', { className: 'lpg-icon' }, h(LockGlyph))
      const title = h('h1', { className: 'lpg-title', id: 'lpg-title' }, heading)
      const desc = h('p', { className: 'lpg-desc', id: 'lpg-desc' }, description)
      const noticeNode = noticeText
        ? h('p', {
            className: 'lpg-notice ' + (noticeTone === 'error' ? 'lpg-notice-error' : 'lpg-notice-info'),
            id: 'lpg-notice',
            role: noticeTone === 'error' ? 'alert' : 'status',
          }, noticeText)
        : null

      let countdownNode = null
      if ((isUnlock || isForgot) && lockActive) {
        countdownNode = h('p', { className: 'lpg-countdown', role: 'timer', 'aria-live': 'off' },
          t('retryAfter', { time: formatCountdown(lockRemainingMs) }))
      }

      let fieldsNode = null
      if (hasForm) {
        const code = noticeTone === 'error' ? notice?.code : undefined
        const passwordInvalid = code === 'empty' || code === 'blank' || code === 'short' || code === 'wrong' || code === 'samePassword'
        const confirmInvalid = code === 'mismatch'
        const questionInvalid = code === 'chooseQuestion'
        const answerInvalid = code === 'answerEmpty' || code === 'wrongAnswer'
        const describedBy = [isSetup || isRecoverySetup ? 'lpg-hint' : '', noticeText ? 'lpg-notice' : '']
          .filter(Boolean)
          .join(' ')
        const formDisabled = busy || lockedHere

        function inputField(id, labelKey, type, value, setValue, inputRef, invalid, autoComplete, placeholder, maxLength, extraDescribedBy) {
          return h('div', { className: 'lpg-field', key: id },
            h('label', { className: 'lpg-label', htmlFor: id }, t(labelKey)),
            h('input', {
              ref: inputRef,
              id,
              name: id,
              className: 'lpg-input',
              type,
              value,
              autoComplete,
              spellCheck: false,
              autoCapitalize: 'none',
              autoCorrect: 'off',
              maxLength,
              disabled: formDisabled,
              'aria-invalid': invalid ? 'true' : undefined,
              'aria-describedby': describedBy + (extraDescribedBy ? ' ' + extraDescribedBy : ''),
              placeholder,
              onChange: event => setValue(event.target.value),
            }))
        }

        function questionField() {
          return h('div', { className: 'lpg-field', key: 'question' },
            h('label', { className: 'lpg-label', htmlFor: 'lpg-question' }, t('labelQuestion')),
            h('select', {
              ref: questionRef,
              id: 'lpg-question',
              name: 'lpg-question',
              className: 'lpg-input lpg-select',
              value: questionId,
              disabled: formDisabled,
              'aria-invalid': questionInvalid ? 'true' : undefined,
              'aria-describedby': describedBy,
              onChange: event => setQuestionId(event.target.value),
            },
            h('option', { value: '' }, t('placeholderQuestion')),
            QUESTIONS.map(([id, key]) => h('option', { key: id, value: id }, t(key)))))
        }

        const passwordField = inputField(
          'lpg-password',
          isForgot ? 'labelNewPassword' : 'labelPassword',
          'password',
          password,
          setPassword,
          passwordRef,
          passwordInvalid,
          isSetup || isForgot ? 'new-password' : 'current-password',
          t(isForgot ? 'labelNewPassword' : 'labelPassword'),
          MAX_PASSWORD_LENGTH,
        )
        const confirmField = inputField(
          'lpg-confirm', 'labelConfirm', 'password', confirmation, setConfirmation, confirmRef,
          confirmInvalid, 'new-password', t('labelConfirm'), MAX_PASSWORD_LENGTH,
        )
        const answerField = inputField(
          'lpg-answer', 'labelAnswer', 'text', answer, setAnswer, answerRef,
          answerInvalid, 'off', t('labelAnswer'), MAX_ANSWER_LENGTH,
          isForgot ? 'lpg-question-text' : undefined,
        )

        if (isSetup) {
          fieldsNode = h('div', { className: 'lpg-fields' }, passwordField, confirmField, questionField(), answerField)
        } else if (isUnlock) {
          fieldsNode = h('div', { className: 'lpg-fields' }, passwordField)
        } else if (isRecoverySetup) {
          fieldsNode = h('div', { className: 'lpg-fields' }, questionField(), answerField)
        } else {
          const questionText = recoveryQuestionId && QUESTION_KEY_BY_ID[recoveryQuestionId]
            ? t(QUESTION_KEY_BY_ID[recoveryQuestionId])
            : t('errorRecoveryUnavailable')
          fieldsNode = h('div', { className: 'lpg-fields' },
            h('div', { className: 'lpg-field' },
              h('span', { className: 'lpg-label' }, t('labelQuestion')),
              h('p', { className: 'lpg-question', id: 'lpg-question-text' }, questionText)),
            answerField,
            passwordField,
            confirmField)
        }
      }

      let buttonNode = null
      if (actionLabel) {
        buttonNode = h('button', {
          className: 'lpg-button',
          type: showRetry ? 'button' : 'submit',
          disabled,
          onClick: showRetry ? actionHandler : undefined,
        }, actionLabel)
      }

      let secondaryNode = null
      if (isUnlock && recoveryQuestionId) {
        secondaryNode = h('button', {
          className: 'lpg-secondary',
          type: 'button',
          disabled: busy || lockActive,
          onClick: openForgot,
        }, t('actionForgot'))
      } else if (isForgot) {
        secondaryNode = h('button', {
          className: 'lpg-secondary',
          type: 'button',
          disabled: busy || lockActive,
          onClick: backToUnlock,
        }, t('actionBackToUnlock'))
      }

      let hintKey = ''
      if (isSetup) hintKey = 'hintSetup'
      else if (isRecoverySetup) hintKey = 'hintRecoverySetup'
      const hintNode = hintKey
        ? h('p', { className: 'lpg-hint', id: 'lpg-hint' }, t(hintKey))
        : null

      const formNode = hasForm
        ? h('form', { className: 'lpg-form', noValidate: true, onSubmit: actionHandler },
            fieldsNode,
            noticeNode,
            countdownNode,
            hintNode,
            buttonNode,
            secondaryNode)
        : h('div', { className: 'lpg-form' }, noticeNode, countdownNode, buttonNode)

      return h('dialog', {
        ref: dialogRef,
        className: 'lpg-dialog',
        'aria-labelledby': 'lpg-title',
        'aria-describedby': 'lpg-desc',
        'aria-busy': busy ? 'true' : undefined,
        onCancel: event => { event.preventDefault() },
      },
      h('div', { className: 'lpg-card' },
        icon,
        h('p', { className: 'lpg-kicker' }, t('appLabel')),
        title,
        desc,
        formNode))
    }

    function ConfigEntry(props) {
      const [, setLocaleRevision] = useState(0)
      useEffect(() => props.subscribe(() => { setLocaleRevision(value => value + 1) }), [props.subscribe])
      return h(ConfigView, props)
    }

    function ConfigView(props) {
      const t = props.t
      const form = props.form
      const snapshot = form?.state
      const raw = snapshot?.value
      const serverValue = raw && typeof raw === 'object' && typeof raw.idleTimeoutMinutes === 'number'
        ? raw.idleTimeoutMinutes
        : undefined
      const [draft, setDraft] = useState(typeof serverValue === 'number' ? String(serverValue) : '')
      const [busy, setBusy] = useState(false)
      const [feedback, setFeedback] = useState(null)

      useEffect(() => {
        if (typeof serverValue === 'number') setDraft(String(serverValue))
      }, [serverValue])

      if (props.view === 'summary') {
        const minutes = typeof serverValue === 'number' ? serverValue : readIdleTimeoutMinutes()
        return t('settingsSummary', { minutes })
      }

      const status = snapshot?.status || 'unavailable'
      const writable = snapshot?.writable === true
      const editable = status === 'ready' && writable && typeof serverValue === 'number'
      const trimmed = String(draft).trim()
      const numeric = Number(trimmed)
      const valid = /^\d+$/.test(trimmed)
        && Number.isInteger(numeric)
        && numeric >= MIN_IDLE_TIMEOUT_MINUTES
        && numeric <= MAX_IDLE_TIMEOUT_MINUTES

      async function submitConfig(event) {
        event.preventDefault()
        if (busy) return
        if (!editable) {
          setFeedback({ tone: 'error', code: 'unavailable' })
          return
        }
        if (!valid) {
          setFeedback({ tone: 'error', code: 'invalid' })
          return
        }
        setBusy(true)
        setFeedback(null)
        try {
          const accepted = await form.mutate(
            [{ op: 'set', path: ['idleTimeoutMinutes'], value: numeric }],
            snapshot.revision,
          )
          if (accepted) {
            publishIdleTimeoutMinutes(numeric)
            setDraft(String(numeric))
            setFeedback({ tone: 'success', code: 'saved', minutes: numeric })
          } else {
            setFeedback({ tone: 'error', code: 'rejected' })
          }
        } catch (error) {
          console.error('[local-password-gate] settings save failed', error)
          setFeedback({ tone: 'error', code: 'rejected' })
        } finally {
          setBusy(false)
        }
      }

      let feedbackText = ''
      if (feedback) {
        if (feedback.code === 'saved') feedbackText = t('settingsSaved', { minutes: feedback.minutes })
        else if (feedback.code === 'invalid') feedbackText = t('settingsInvalid')
        else if (feedback.code === 'unavailable') feedbackText = t('settingsUnavailable')
        else feedbackText = t('settingsRejected')
      }

      if (status !== 'ready') {
        return h('div', { className: 'lpg-config' },
          h('p', { className: 'lpg-config-status', role: 'status' },
            t(status === 'loading' ? 'settingsLoading' : 'settingsUnavailable')))
      }

      const feedbackId = feedbackText ? 'lpg-idle-feedback' : ''
      const describedBy = 'lpg-idle-help' + (feedbackId ? ' ' + feedbackId : '')
      return h('div', { className: 'lpg-config' },
        h('form', { className: 'lpg-config', noValidate: true, onSubmit: submitConfig },
          h('div', { className: 'lpg-config-row' },
            h('div', { className: 'lpg-config-copy' },
              h('label', { className: 'lpg-config-label', htmlFor: 'lpg-idle-timeout' }, t('settingsLabel')),
              h('p', { className: 'lpg-config-help', id: 'lpg-idle-help' }, t('settingsHelp'))),
            h('div', { className: 'lpg-config-control' },
              h('input', {
                id: 'lpg-idle-timeout',
                className: 'lpg-config-input',
                type: 'number',
                min: MIN_IDLE_TIMEOUT_MINUTES,
                max: MAX_IDLE_TIMEOUT_MINUTES,
                step: 1,
                inputMode: 'numeric',
                value: draft,
                disabled: !editable || busy,
                'aria-invalid': feedback?.code === 'invalid' ? 'true' : undefined,
                'aria-describedby': describedBy,
                onChange: event => {
                  setDraft(event.target.value)
                  if (feedback) setFeedback(null)
                },
              }),
              h('span', { className: 'lpg-config-unit' }, t('settingsUnit')))),
          h('div', { className: 'lpg-config-actions' },
            h('button', {
              className: 'lpg-config-save',
              type: 'submit',
              disabled: busy || !editable,
            }, busy ? t('settingsSaving') : t('settingsSave'))),
          feedbackText
            ? h('p', {
                className: 'lpg-config-feedback',
                id: 'lpg-idle-feedback',
                role: feedback.tone === 'error' ? 'alert' : 'status',
              }, feedbackText)
            : null,
          !writable
            ? h('p', { className: 'lpg-config-status' }, t('settingsReadOnly'))
            : null))
    }

    return {
      inject: ['slots', 'locale'],
      apply(ctx) {
        ctx.effect(() => {
          if (typeof document === 'undefined') return () => {}
          const style = document.createElement('style')
          style.setAttribute('data-local-password-gate', '')
          style.textContent = CSS
          document.head.appendChild(style)
          return () => { style.remove() }
        })
        ctx.effect(() => {
          const disposeZh = ctx.locale.register(NAMESPACE, 'zh', DICTIONARY.zh)
          let disposeEn
          try {
            disposeEn = ctx.locale.register(NAMESPACE, 'en', DICTIONARY.en)
          } catch (error) {
            disposeZh()
            throw error
          }
          return () => {
            disposeEn()
            disposeZh()
          }
        })

        const t = ctx.locale.bind(NAMESPACE)
        const subscribe = listener => ctx.locale.subscribe(listener)
        ctx.slots.inject('shell.overlay', () => ctx.slots.register({
          name: 'shell.overlay',
          id: 'local-password-gate.lock-screen',
          order: 1000,
        }, props => h(GateView, { ...props, t, subscribe })))
        ctx.slots.inject('plugins.row.config', () => ctx.slots.register({
          name: 'plugins.row.config',
          key: ROW_CONFIG_KEY,
          locale: NAMESPACE,
        }, props => h(ConfigEntry, { ...props, t, subscribe })))
      },
    }
  },
})
