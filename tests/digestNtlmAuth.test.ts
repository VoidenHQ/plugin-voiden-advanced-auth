import { test } from 'node:test'
import assert from 'node:assert/strict'
import createRunner, { buildAuthRows } from '../src/runner.ts'

type TableRowInput = { key: string; value: string; disabled?: boolean }

function expandedAuthBlock(authType: string, rows: TableRowInput[]) {
  return {
    type: 'auth',
    attrs: { authType },
    content: [
      {
        type: 'table',
        content: rows.map(({ key, value, disabled = false }) => ({
          type: 'tableRow',
          attrs: { disabled },
          content: [
            { type: 'tableCell', content: [{ type: 'paragraph', content: [{ type: 'text', text: key }] }] },
            { type: 'tableCell', content: [{ type: 'paragraph', content: [{ type: 'text', text: value }] }] },
          ],
        })),
      },
    ],
  }
}

function compactAuthBlock(authType: string, rows: TableRowInput[]) {
  return {
    type: 'auth',
    attrs: { authType },
    content: [
      {
        type: 'table',
        rows: rows.map(({ key, value, disabled = false }) => ({
          attrs: { disabled },
          row: [key, value],
        })),
      },
    ],
  }
}

function compileRequest(authBlock: unknown) {
  const hooks: Array<{ stage: string; handler: (ctx: unknown) => void }> = []
  let buildHandler: ((req: any, blocks: any[]) => any) | undefined

  createRunner({
    onBuildRequest: (handler: (req: any, blocks: any[]) => any) => {
      buildHandler = handler
    },
    pipeline: {
      registerHook: (stage: string, handler: (ctx: unknown) => void) => {
        hooks.push({ stage, handler })
      },
    },
  } as any).onload()

  const warnings: string[] = []
  const origWarn = console.warn
  console.warn = (...args: unknown[]) => {
    warnings.push(args.map(String).join(' '))
  }

  try {
    const blocks = [authBlock]
    const built = buildHandler ? buildHandler({ headers: [], queryParams: [] }, blocks) : { headers: [], queryParams: [] }
    const requestState: { headers: Array<{ key: string; value: string; enabled: boolean }>; auth?: unknown } = {
      headers: [...(built.headers ?? [])],
    }
    const editor = { getJSON: () => ({ content: blocks }) }
    const addHeader = (key: string, value: string) => requestState.headers.push({ key, value, enabled: true })

    for (const hook of hooks.filter((h) => h.stage === 'request-compilation')) {
      hook.handler({ editor, requestState, addHeader })
    }

    return { built, requestState, warnings }
  } finally {
    console.warn = origWarn
  }
}

test('passes digest auth to the shared executor as digest-auth without warning', () => {
  const block = expandedAuthBlock('digest', [
    { key: 'username', value: '{{DIGEST_USER}}' },
    { key: 'password', value: '{{DIGEST_PASS}}' },
    { key: 'realm', value: 'api-realm' },
    { key: 'algorithm', value: 'MD5' },
  ])

  const { built, requestState, warnings } = compileRequest(block)
  assert.deepEqual(warnings, [])
  assert.deepEqual(built.headers, [])
  assert.deepEqual(built.queryParams, [])
  assert.deepEqual(requestState.headers, [])
  assert.deepEqual(requestState.auth, {
    enabled: true,
    type: 'digest-auth',
    config: {
      username: '{{DIGEST_USER}}',
      password: '{{DIGEST_PASS}}',
      realm: 'api-realm',
      algorithm: 'MD5',
    },
  })
})

test('passes ntlm auth to the shared executor as ntlm without warning', () => {
  const block = expandedAuthBlock('ntlm', [
    { key: 'username', value: '{{NTLM_USER}}' },
    { key: 'password', value: '{{NTLM_PASS}}' },
    { key: 'domain', value: '{{NTLM_DOMAIN}}' },
    { key: 'workstation', value: 'WORKSTATION-1' },
  ])

  const { built, requestState, warnings } = compileRequest(block)
  assert.deepEqual(warnings, [])
  assert.deepEqual(built.headers, [])
  assert.deepEqual(built.queryParams, [])
  assert.deepEqual(requestState.headers, [])
  assert.deepEqual(requestState.auth, {
    enabled: true,
    type: 'ntlm',
    config: {
      username: '{{NTLM_USER}}',
      password: '{{NTLM_PASS}}',
      domain: '{{NTLM_DOMAIN}}',
      workstation: 'WORKSTATION-1',
    },
  })
})

test('supports compact table rows for digest and ntlm blocks', () => {
  const digestBlock = compactAuthBlock('digest', [
    { key: 'username', value: 'alice' },
    { key: 'password', value: 'secret' },
  ])
  const ntlmBlock = compactAuthBlock('ntlm', [
    { key: 'username', value: 'bob' },
    { key: 'password', value: 'pw' },
    { key: 'domain', value: 'CORP' },
  ])

  assert.deepEqual(compileRequest(digestBlock).requestState.auth, {
    enabled: true,
    type: 'digest-auth',
    config: { username: 'alice', password: 'secret' },
  })
  assert.deepEqual(compileRequest(ntlmBlock).requestState.auth, {
    enabled: true,
    type: 'ntlm',
    config: { username: 'bob', password: 'pw', domain: 'CORP' },
  })
})

test('omits disabled rows from digest and ntlm config', () => {
  const digestBlock = expandedAuthBlock('digest', [
    { key: 'username', value: 'alice' },
    { key: 'password', value: 'secret' },
    { key: 'realm', value: 'ignored-realm', disabled: true },
  ])
  const ntlmBlock = expandedAuthBlock('ntlm', [
    { key: 'username', value: 'alice' },
    { key: 'password', value: 'secret' },
    { key: 'domain', value: 'CORP', disabled: true },
    { key: 'workstation', value: 'WS01', disabled: false },
  ])

  assert.deepEqual(compileRequest(digestBlock).requestState.auth, {
    enabled: true,
    type: 'digest-auth',
    config: {
      username: 'alice',
      password: 'secret',
    },
  })
  assert.deepEqual(compileRequest(ntlmBlock).requestState.auth, {
    enabled: true,
    type: 'ntlm',
    config: {
      username: 'alice',
      password: 'secret',
      workstation: 'WS01',
    },
  })
})

test('buildAuthRows leaves digest and ntlm to the executor', () => {
  const digestBlock = expandedAuthBlock('digest', [
    { key: 'username', value: 'alice' },
    { key: 'password', value: 'secret' },
  ])
  const ntlmBlock = expandedAuthBlock('ntlm', [
    { key: 'username', value: 'bob' },
    { key: 'password', value: 'pw' },
  ])

  assert.deepEqual(buildAuthRows([digestBlock as any]), { headers: [], queryParams: [] })
  assert.deepEqual(buildAuthRows([ntlmBlock as any]), { headers: [], queryParams: [] })
})

test('still warns on unsupported auth types', () => {
  const block = expandedAuthBlock('oauth1', [
    { key: 'consumer_key', value: 'k' },
  ])

  const { requestState, warnings } = compileRequest(block)
  assert.equal(requestState.auth, undefined)
  assert.equal(warnings.length, 1)
  assert.match(warnings[0], /"oauth1" auth is not supported by voiden-runner/)
})
