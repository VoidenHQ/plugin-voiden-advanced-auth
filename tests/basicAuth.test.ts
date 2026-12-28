import { test } from 'node:test'
import assert from 'node:assert/strict'
import createRunner from '../src/runner.ts'

const authBlock = (username: string, password: string) => ({
  type: 'auth',
  attrs: { authType: 'basic' },
  content: [{ type: 'table', rows: [{ row: ['username', username] }, { row: ['password', password] }] }],
})

type Headers = Array<{ key: string; value: string; enabled: boolean }>

/**
 * Runs the plugin's hooks in the pipeline's order: request-compilation, then whatever a pre-request
 * script does, then pre-send (which gets no editor). Returns the headers that would be sent.
 */
function headersFor(
  username: string,
  password: string,
  editorExtras: Record<string, unknown>,
  script: (headers: Headers) => void = () => {},
) {
  const hooks: Array<{ stage: string; handler: (ctx: unknown) => void; priority: number }> = []
  createRunner({
    onBuildRequest: () => {},
    pipeline: {
      registerHook: (stage: string, handler: (ctx: unknown) => void, priority = 100) =>
        hooks.push({ stage, handler, priority }),
    },
  } as any).onload()
  const run = (stage: string, ctx: unknown) =>
    hooks.filter((hook) => hook.stage === stage).sort((a, b) => a.priority - b.priority).forEach((hook) => hook.handler(ctx))

  const requestState: { headers: Headers; metadata?: unknown } = { headers: [] }
  const editor = { getJSON: () => ({ content: [authBlock(username, password)] }), ...editorExtras }
  const addHeader = (key: string, value: string) => requestState.headers.push({ key, value, enabled: true })
  run('request-compilation', { editor, requestState, addHeader })
  script(requestState.headers)
  // voiden-scripting's pre-request script runs at priority 15: these hooks must come after it.
  assert.ok(hooks.every((hook) => hook.stage !== 'pre-send' || hook.priority > 15))
  run('pre-send', { requestState })
  return Object.fromEntries(requestState.headers.map((header) => [header.key, header.value]))
}

const basic = (credentials: string) => `Basic ${Buffer.from(credentials).toString('base64')}`

/** Stands in for voiden-runner's resolver: env, runtime and data values, unknown names unchanged. */
const resolver = (values: Record<string, string>) => ({
  __cliReplaceVariables: (text: string) =>
    text.replace(/\{\{([^}]+)\}\}/g, (match, name) => values[name.trim()] ?? match),
})

test('encodes env, runtime and data values', () => {
  const editor = resolver({ USER: 'ana', 'process.token': 't0k', 'data.suffix': '!' })
  const headers = headersFor('{{USER}}', '{{process.token}}{{data.suffix}}', editor)
  assert.equal(headers.Authorization, basic('ana:t0k!'))
})

test('sends only the unresolved names, so the runner blocks the request', () => {
  const headers = headersFor('admin-user', '{{MISSING}}', resolver({}))
  assert.equal(headers.Authorization, 'Basic {{MISSING}}')
})

test('never puts resolved credentials in an unencoded header', () => {
  const headers = headersFor('{{USER}}', '{{process.absent}} {{MISSING}}', resolver({ USER: 'ana' }))
  assert.equal(headers.Authorization, 'Basic {{process.absent}} {{MISSING}}')
})

test('leaves faker references alone', () => {
  const headers = headersFor('{{$faker.internet.username()}}', 'pw', resolver({}))
  assert.equal(headers.Authorization, basic('{{$faker.internet.username()}}:pw'))
})

test('on an older runner, still blocks a missing env variable', () => {
  const headers = headersFor('admin', '{{MISSING}}', { __cliEnv: {} })
  assert.equal(headers.Authorization, 'Basic {{MISSING}}')
})

test('on an older runner, leaves runtime and data references as before', () => {
  // That runner would substitute them into an unencoded header if they were sent as names.
  const headers = headersFor('admin', '{{process.token}}', { __cliEnv: {} })
  assert.equal(headers.Authorization, basic('admin:{{process.token}}'))
})

test('encodes env values on an older runner', () => {
  const headers = headersFor('admin', '{{PASS}}', { __cliEnv: { PASS: 's3cret' } })
  assert.equal(headers.Authorization, basic('admin:s3cret'))
})

test('encodes a variable that a pre-request script sets', () => {
  const values: Record<string, string> = {}
  const headers = headersFor('admin', '{{process.fromScript}}', resolver(values), () => {
    values['process.fromScript'] = 'pw'
  })
  assert.equal(headers.Authorization, basic('admin:pw'))
})

test('keeps an Authorization header that a pre-request script replaced', () => {
  const headers = headersFor('admin', 'pw', resolver({}), (rows) => (rows[0].value = 'Bearer from-script'))
  assert.equal(headers.Authorization, 'Bearer from-script')
})

test('does not restore an Authorization header that a pre-request script removed', () => {
  const headers = headersFor('admin', 'pw', resolver({}), (rows) => rows.splice(0))
  assert.equal(headers.Authorization, undefined)
})
