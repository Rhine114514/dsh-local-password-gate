import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import vm from 'node:vm'
import { fileURLToPath } from 'node:url'

import {
  DEFAULT_IDLE_TIMEOUT_MINUTES,
  MAX_IDLE_TIMEOUT_MINUTES,
  MIN_IDLE_TIMEOUT_MINUTES,
  RECOVERY_QUESTION_IDS,
} from '../policy.js'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const read = relative => fs.readFileSync(path.join(root, relative), 'utf8')
const pkg = JSON.parse(read('package.json'))

test('manifest exports, DSH faces, and every published file are present', () => {
  assert.equal(pkg.name, '@local/local-password-gate')
  assert.equal(pkg.type, 'module')
  assert.notEqual(pkg.private, true)
  assert.equal(pkg.license, 'MIT')
  assert.equal(pkg.repository.url, 'git+https://github.com/Rhine114514/dsh-local-password-gate.git')
  assert.equal(pkg.engines.dsh, '^0.3.0-rc.3')
  assert.equal(pkg.dsh.client.platform, 'web')
  assert.equal(pkg.dsh.client.immediately, true)
  assert.equal(pkg.dsh.bundle.patch, './cordis.patch.yml')
  assert.match(pkg.peerDependencies['@deepseek-ai/schemastery'], /^\^3\./)

  for (const [key, relative] of Object.entries(pkg.exports)) {
    if (key.includes('*')) continue
    assert.equal(fs.statSync(path.join(root, relative)).isFile(), true, `${key} -> ${relative}`)
  }
  const locales = fs.readdirSync(path.join(root, 'locale')).filter(name => name.endsWith('.json'))
  assert.deepEqual(locales.sort(), ['en.json', 'zh.json'])

  for (const entry of pkg.files) {
    if (entry.includes('*')) {
      const directory = path.join(root, path.dirname(entry))
      const suffix = path.extname(entry)
      const files = fs.readdirSync(directory).filter(name => name.endsWith(suffix))
      assert.ok(files.length > 0, `${entry} must match files`)
      for (const name of files) assert.equal(fs.statSync(path.join(directory, name)).isFile(), true)
    } else {
      assert.equal(fs.statSync(path.join(root, entry)).isFile(), true, `${entry} must exist`)
    }
  }
  for (const runtimeFile of ['index.js', 'client.js', 'gate-core.js', 'route.js', 'policy.js', 'cordis.patch.yml']) {
    assert.ok(pkg.files.includes(runtimeFile), `${runtimeFile} must be in files`)
  }
})

test('bundle patch mounts the package under one unique row', () => {
  const patch = read('cordis.patch.yml')
  assert.match(patch, /^- insert:\s*$/m)
  assert.match(patch, /^\s+- id: local-password-gate\s*$/m)
  assert.match(patch, /^\s+name: '@local\/local-password-gate'\s*$/m)
  assert.equal((patch.match(/local-password-gate/g) || []).length, 2)
})

test('locale metadata is complete, localized, and has no missing detail document', () => {
  for (const localeName of ['en', 'zh']) {
    const locale = JSON.parse(read(`locale/${localeName}.json`))
    assert.ok(locale.meta.title.length > 0)
    assert.ok(locale.meta.description.length > 80)
    assert.equal(locale.meta.detail, undefined)
  }
  assert.equal(JSON.parse(read('locale/zh.json')).meta.title, '本地密码锁')
  assert.match(JSON.parse(read('locale/zh.json')).meta.description, /3 次.*5 分钟/)
  assert.match(JSON.parse(read('locale/en.json')).meta.description, /Three wrong passwords.*5 minutes/i)
})

test('icon is a small 256px PNG with transparent corners', () => {
  const bytes = fs.readFileSync(path.join(root, 'icon.png'))
  assert.deepEqual([...bytes.subarray(0, 8)], [137, 80, 78, 71, 13, 10, 26, 10])
  assert.equal(bytes.readUInt32BE(16), 256)
  assert.equal(bytes.readUInt32BE(20), 256)
  assert.ok(bytes.length < 256 * 1024)
})

test('client module syntax, slot registration, locale dictionaries, and theme variables are valid', () => {
  const source = read('client.js')
  new vm.Script(source, { filename: 'client.js' })

  const requireCalls = [...source.matchAll(/require\((['"])([^'"]+)\1\)/g)].map(match => match[2])
  assert.deepEqual([...new Set(requireCalls)], ['react'])
  assert.equal(source.includes('@deepseek-ai/dsh-client-'), false)

  const tokens = [...source.matchAll(/var\((--[a-zA-Z0-9-]+)/g)].map(match => match[1])
  assert.ok(tokens.length > 10)
  assert.equal(tokens.every(token => token.startsWith('--dsw-alias-')), true, `non-theme variables: ${tokens.filter(t => !t.startsWith('--dsw-alias-')).join(', ')}`)
  for (const token of [
    '--dsw-alias-bg-base', '--dsw-alias-bg-layer-1', '--dsw-alias-bg-layer-2', '--dsw-alias-border-l1',
    '--dsw-alias-border-l2', '--dsw-alias-brand-primary', '--dsw-alias-label-primary', '--dsw-alias-label-secondary',
    '--dsw-alias-state-error-primary',
  ]) assert.ok(tokens.includes(token), `missing theme token ${token}`)
  assert.equal(/#[0-9a-f]{3,8}\b|rgba?\(|hsla?\(/i.test(source), false, 'the lock screen must not hard-code visible colors')
  assert.ok(tokens.includes('--dsw-alias-bg-overlay') || tokens.includes('--dsw-alias-bg-base'))

  const registeredLocales = {}
  const injectedSlots = []
  const slotRegistrations = []
  let loader = null

  const fakeReact = {
    createElement() { throw new Error('render is intentionally not exercised by this Node smoke test') },
    useEffect() {},
    useRef() {},
    useState() {},
  }
  const fakeWindow = {
    __ModuleLoader__: {
      load(definition) { loader = definition },
    },
  }
  const context = vm.createContext({ window: fakeWindow })
  new vm.Script(source, { filename: 'client.js' }).runInContext(context)
  assert.ok(loader)
  assert.equal(loader.id, '@local/local-password-gate')
  const plugin = loader.factory(specifier => {
    assert.equal(specifier, 'react')
    return fakeReact
  })
  assert.deepEqual([...plugin.inject], ['slots', 'locale'])
  const fakeContext = {
    effect(callback) {
      const dispose = callback()
      assert.equal(typeof dispose, 'function')
      return () => {}
    },
    locale: {
      register(namespace, locale, dictionary) {
        assert.equal(namespace, 'localPasswordGate')
        assert.equal(registeredLocales[locale], undefined)
        registeredLocales[locale] = dictionary
        return () => {}
      },
      bind(namespace) {
        assert.equal(namespace, 'localPasswordGate')
        return key => key
      },
      subscribe() { return () => {} },
    },
    slots: {
      inject(name, callback) {
        injectedSlots.push(name)
        callback()
        return () => {}
      },
      register(options, component) {
        slotRegistrations.push({ options: { ...options }, component })
        return () => {}
      },
    },
  }
  plugin.apply(fakeContext)
  assert.deepEqual(injectedSlots.sort(), ['plugins.row.config', 'shell.overlay'])
  assert.deepEqual(slotRegistrations[0].options, {
    name: 'shell.overlay',
    id: 'local-password-gate.lock-screen',
    order: 1000,
  })
  assert.deepEqual(slotRegistrations[1].options, {
    name: 'plugins.row.config',
    key: '@local/local-password-gate#local-password-gate',
    locale: 'localPasswordGate',
  })
  assert.equal(slotRegistrations.every(entry => typeof entry.component === 'function'), true)
  assert.deepEqual(Object.keys(registeredLocales).sort(), ['en', 'zh'])
  assert.deepEqual(Object.keys(registeredLocales.zh).sort(), Object.keys(registeredLocales.en).sort())
  for (const dictionary of Object.values(registeredLocales)) {
    for (const [key, value] of Object.entries(dictionary)) {
      assert.equal(typeof value, 'string', key)
      assert.ok(value.length > 0, key)
    }
  }
  assert.ok(source.includes('新密码不能与之前的密码相同！'))
  assert.ok(source.includes('The new password cannot be the same as the previous one!'))
  const clientQuestions = [...source.matchAll(/\['([a-z-]+)', '(question[A-Za-z]+)'\]/g)]
    .map(match => ({ id: match[1], key: match[2] }))
  assert.deepEqual(clientQuestions.map(question => question.id).sort(), [...RECOVERY_QUESTION_IDS].sort())
  for (const question of clientQuestions) {
    assert.ok(registeredLocales.zh[question.key], `zh dictionary is missing ${question.key}`)
    assert.ok(registeredLocales.en[question.key], `en dictionary is missing ${question.key}`)
  }
  assert.equal('hintUnlock' in registeredLocales.zh, false)
  assert.equal('hintUnlock' in registeredLocales.en, false)
  assert.equal('hintForgot' in registeredLocales.zh, false)
  for (const description of [registeredLocales.zh.descUnlock, registeredLocales.en.descUnlock]) {
    assert.equal(/3\s*次|5\s*分钟|5-minute|3 wrong/i.test(description), false)
  }
  assert.equal(DEFAULT_IDLE_TIMEOUT_MINUTES, 5)
  assert.ok(MIN_IDLE_TIMEOUT_MINUTES >= 1 && MAX_IDLE_TIMEOUT_MINUTES >= 60)
  assert.ok(source.includes(`const DEFAULT_IDLE_TIMEOUT_MINUTES = ${DEFAULT_IDLE_TIMEOUT_MINUTES}`))
  assert.ok(source.includes(`const MIN_IDLE_TIMEOUT_MINUTES = ${MIN_IDLE_TIMEOUT_MINUTES}`))
  assert.ok(source.includes(`const MAX_IDLE_TIMEOUT_MINUTES = ${MAX_IDLE_TIMEOUT_MINUTES}`))
  const indexSource = read('index.js')
  for (const marker of [
    "import Schema from '@deepseek-ai/schemastery'",
    'export const Config = Schema.object({',
    'idleTimeoutMinutes: Schema.number()',
    '.min(MIN_IDLE_TIMEOUT_MINUTES)',
    '.max(MAX_IDLE_TIMEOUT_MINUTES)',
    '.default(DEFAULT_IDLE_TIMEOUT_MINUTES)',
    '.volatile()',
    'getIdleTimeoutMinutes: idleTimeoutMinutes',
    "settings.configure({ auto: false }, ctx.fiber)",
  ]) assert.ok(indexSource.includes(marker), `Host config is missing marker: ${marker}`)
  for (const marker of [
    'removeItem(TOKEN_KEY)', "request('lock'", "request('set-recovery'", "request('recover'",
    'ignoreStaleToken', 'focusAndSelect', 'const tokenRef = useRef', 'const phaseRef = useRef',
    "const activityEvents = ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart']",
    'window.performance.now()', 'setInterval(checkIdle, 1000)', 'visibilityState === \'visible\'',
    "ctx.slots.inject('plugins.row.config'", 'ROW_CONFIG_KEY', 'form.mutate(',
    'publishIdleTimeoutMinutes', 'configuredIdleTimeoutMinutes',
    'const dialogVisible = phase !== PHASE.unlocked', '}, [dialogVisible])',
  ]) assert.ok(source.includes(marker), `client is missing lifecycle marker: ${marker}`)
  for (const removed of ["addEventListener('pagehide'", "addEventListener('pageshow'", 'secureWhenHidden()', "visibilityState === 'hidden'"]) {
    assert.equal(source.includes(removed), false, `client still contains hidden-window relock path: ${removed}`)
  }
  const usedKeys = [...new Set([...source.matchAll(/\bt\('([A-Za-z]+)'/g)].map(match => match[1]))]
  assert.ok(usedKeys.length > 20)
  for (const key of usedKeys) {
    assert.ok(registeredLocales.zh[key], `zh dictionary is missing ${key}`)
    assert.ok(registeredLocales.en[key], `en dictionary is missing ${key}`)
  }
})

test('production runtime has no bypass, reload loop, or hard-coded local origin', () => {
  const runtime = ['index.js', 'gate-core.js', 'route.js', 'client.js', 'policy.js', 'cordis.patch.yml', 'package.json']
    .map(read)
    .join('\n')
  for (const forbidden of [/backdoor/i, /bypass/i, /DSH_PASSWORD_GATE_TEST/i, /127\.0\.0\.1:\d+/, /location\.reload\s*\(/, /location\.href\s*=/, /setInterval\([^)]*refreshStatus/]) {
    assert.equal(forbidden.test(runtime), false, `unexpected production token: ${forbidden}`)
  }
  assert.equal(/refreshStatus/.test(read('client.js')), true)
})
