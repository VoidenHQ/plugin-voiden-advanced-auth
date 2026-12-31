import { Buffer } from 'node:buffer'
import type { RunnerFactory, RunnerContext, Block } from '@voiden/sdk/runner'

/**
 * voiden-advanced-auth — headless pipeline hook runner.
 *
 * Owns parsing the `auth` block and turning it into extra header/query rows
 * for the headless (CLI/voiden-mcp) request-build pipeline — mirroring
 * apps/ui/src/core/request-engine/getRequestFromJson.ts (parseAuthNode) +
 * sendRequestHybrid.ts (getHeaders/getParameters), the logic the real app
 * applies before a request ever reaches the shared executor. Previously this
 * plugin did nothing headlessly and nothing else read the `auth` block either
 * (not voiden-rest-api, not the IPC adapter, not the shared executor in
 * @voiden/executors secureRequest.ts) — every headless request silently ran
 * with auth completely ignored, regardless of authType.
 *
 * bearer, basic and apiKey become header/query rows here. awsSignature, hawk,
 * digest and ntlm are passed on as `requestState.auth` for the shared executor
 * to apply (signing or answering the challenge). Other types are not supported
 * headlessly and only warn.
 *
 * Default export: RunnerFactory — called by voiden-runner's plugin loader.
 */

type Row = { key: string; value: string; enabled: boolean }

/** A cell's plain-text value, navigating the tableCell -> paragraph -> text
 *  shape @voiden/executors' voidParser.ts always inflates a compact-saved
 *  table into — same reading as voiden-rest-api's runner.ts cellText. */
function cellText(cell: any): string {
  return String(cell?.content?.[0]?.content?.[0]?.text ?? '').trim()
}

function extractRows(block: any): Row[] {
  const rows: Row[] = []
  if (!Array.isArray(block?.content)) return rows
  for (const child of block.content) {
    if (child.type !== 'table') continue

    // Expanded tableRow/tableCell form — what parseVoidFile always produces
    // now. Reading only the compact `{ rows: [...] }` shorthand below found
    // zero rows headlessly, so every credential went out empty (`Basic Og==`,
    // `Bearer `). The compact branch is kept as a defensive fallback for
    // anything that hands this function un-inflated blocks directly.
    if (Array.isArray(child.content)) {
      for (const tableRow of child.content) {
        if (tableRow.type !== 'tableRow') continue
        const disabled = tableRow.attrs?.disabled === true
        const cells = Array.isArray(tableRow.content) ? tableRow.content : []
        const key = cellText(cells[0])
        const value = cellText(cells[1])
        if (key) rows.push({ key, value, enabled: !disabled })
      }
      continue
    }

    if (Array.isArray(child.rows)) {
      for (const r of child.rows) {
        const disabled = r.attrs?.disabled === true
        if (Array.isArray(r.row) && r.row.length >= 2) {
          const key   = String(r.row[0] ?? '').trim()
          const value = String(r.row[1] ?? '').trim()
          if (key) rows.push({ key, value, enabled: !disabled })
        }
      }
    }
  }
  return rows
}

/** Same `{{KEY}}` substitution as @voiden/executors' replaceEnvVars — unknown
 *  keys are left as-is. */
function replaceEnvVars(text: string, env: Record<string, string>): string {
  return text.replace(/\{\{([^}]+)\}\}/g, (match, key) => env[key.trim()] ?? match)
}

type Resolve = (text: string) => string

/** `$req`, `$res` and `$faker` are filled in elsewhere: the executor doesn't block them either. */
const NOT_A_VARIABLE = /^\$(req|res|faker)(\.|$)/

/** The names in `text` that `resolve` has no value for. */
function unresolvedNames(text: string, resolve: Resolve): string[] {
  return [...text.matchAll(/\{\{([^}]+)\}\}/g)]
    .filter(([reference]) => resolve(reference) === reference)
    .map(([, name]) => name.trim())
    .filter((name) => !NOT_A_VARIABLE.test(name))
}

/**
 * The Basic auth header. Once encoded, the executor's unresolved-variable check can't see into it,
 * so with a value missing the header carries only the unresolved `{{names}}` — never the
 * credentials — and the executor blocks the request.
 *
 * `resolve` is voiden-runner's own substitution. Older runners don't provide it: only `env` is
 * known there, and runtime/data references stay as they were, because naming them in the header
 * would make that runner substitute them into it unencoded.
 */
function basicAuthValue(config: Record<string, string>, env: Record<string, string>, resolve?: Resolve): string {
  const substitute = resolve ?? ((text: string) => replaceEnvVars(text, env))
  const credentials = `${substitute(config.username || '')}:${substitute(config.password || '')}`

  let missing = unresolvedNames(credentials, substitute)
  if (!resolve) missing = missing.filter((name) => !name.startsWith('process.') && !name.startsWith('data.'))
  if (missing.length > 0) return `Basic ${[...new Set(missing)].map((name) => `{{${name}}}`).join(' ')}`

  return `Basic ${Buffer.from(credentials).toString('base64')}`
}

const SIGNED_BY_EXECUTOR: Record<string, string> = {
  awsSignature: 'aws-signature',
  hawk: 'hawk',
  digest: 'digest-auth',
  ntlm: 'ntlm',
}
const APPLIED_HEADLESSLY = ['bearer', 'basic', 'apiKey', 'oauth2', 'inherit', 'none', ...Object.keys(SIGNED_BY_EXECUTOR)]

function getConfig(authBlock: unknown): Record<string, string> {
  const config: Record<string, string> = {}
  for (const row of extractRows(authBlock)) config[row.key] = row.value
  return config
}

function getAuthType(blocks: Block[]): string | undefined {
  return (blocks.find((b: any) => b.type === 'auth') as any)?.attrs?.authType
}

/**
 * Named export for direct use/testing — parses the `auth` block (if any) out
 * of a document's blocks and returns the header/query rows it contributes.
 * Returns empty arrays when there's no local auth block, or it's inherit/none.
 *
 * `env` and `resolve` substitute `{{VAR}}` in basic-auth credentials before
 * they're base64-encoded — see basicAuthValue.
 */
export function buildAuthRows(
  blocks: Block[],
  env: Record<string, string> = {},
  resolve?: Resolve,
): { headers: Row[]; queryParams: Row[] } {
  const authBlock: any = blocks.find((b: any) => b.type === 'auth')
  const authType: string | undefined = authBlock?.attrs?.authType
  if (!authBlock || !authType || authType === 'inherit' || authType === 'none') {
    return { headers: [], queryParams: [] }
  }

  const config = getConfig(authBlock)

  const headers: Row[] = []
  const queryParams: Row[] = []

  switch (authType) {
    case 'bearer': {
      const token = config.token || ''
      headers.push({ key: 'Authorization', value: `Bearer ${token}`, enabled: true })
      break
    }
    case 'basic': {
      headers.push({ key: 'Authorization', value: basicAuthValue(config, env, resolve), enabled: true })
      break
    }
    case 'apiKey': {
      const key = config.key || ''
      const value = config.value || ''
      const addTo = config.add_to || 'header'
      if (key && addTo === 'query') queryParams.push({ key, value, enabled: true })
      else if (key) headers.push({ key, value, enabled: true })
      break
    }
    default:
      break
  }

  return { headers, queryParams }
}

const createAdvancedAuthRunner: RunnerFactory = (context: RunnerContext) => {
  return {
    onload() {
      // ── Request builder ───────────────────────────────────────────────────
      // onBuildRequest handlers run in plugin-load order (registry order — not
      // guaranteed to run before or after voiden-rest-api's own handler), each
      // receiving the previous handler's output as `request`. We append our
      // auth-derived rows onto whatever headers/queryParams are already present
      // (rather than replacing them) so voiden-rest-api's headers-table/query-table
      // rows survive regardless of which plugin's handler runs first.
      context.onBuildRequest((request, blocks) => {
        // Basic auth is applied in the request-compilation hook below instead,
        // where the run's environment is available to resolve its credentials.
        if (getAuthType(blocks as Block[]) === 'basic') return request
        const { headers, queryParams } = buildAuthRows(blocks as Block[])
        if (headers.length === 0 && queryParams.length === 0) return request

        const priorHeaders = Array.isArray((request as any)?.headers) ? (request as any).headers : []
        const priorQueryParams = Array.isArray((request as any)?.queryParams) ? (request as any).queryParams : []
        return {
          ...(request as any),
          headers: [...priorHeaders, ...headers],
          queryParams: [...priorQueryParams, ...queryParams],
        }
      })

      // ── AWS Signature / Hawk / Digest / NTLM ──────────────────────────────
      context.pipeline.registerHook('request-compilation', ({ editor, requestState }: any) => {
        const blocks: Block[] = editor?.getJSON?.()?.content ?? []
        const authType = getAuthType(blocks)
        if (!authType) return
        if (!APPLIED_HEADLESSLY.includes(authType)) {
          console.warn(`  [voiden-advanced-auth] "${authType}" auth is not supported by voiden-runner: this request is sent without it`)
          return
        }
        const type = SIGNED_BY_EXECUTOR[authType]
        if (type) requestState.auth = { enabled: true, type, config: getConfig(blocks.find((b: any) => b.type === 'auth')) }
      })

      // ── Basic auth ────────────────────────────────────────────────────────
      // Runs after the request is built. voiden-runner's headless editor shim
      // carries the run's environment as `__cliEnv` (the same object
      // voiden-scripting reads for voiden.env.get), and newer runners also
      // `__cliReplaceVariables`, which covers runtime and data variables too.
      context.pipeline.registerHook('request-compilation', ({ editor, requestState, addHeader }: any) => {
        const blocks: Block[] = editor?.getJSON?.()?.content ?? []
        if (getAuthType(blocks) !== 'basic') return
        const build = () => buildAuthRows(blocks, editor?.__cliEnv ?? {}, editor?.__cliReplaceVariables).headers[0]
        const header = build()
        if (!header) return
        addHeader(header.key, header.value)
        ;(requestState.metadata ??= {}).basicAuth = { added: header.value, build }
      })

      // A pre-request script can set the variables the credentials use, so encode again once it
      // has run (priority 15). A header the script changed or removed is left as the script had it.
      context.pipeline.registerHook(
        'pre-send',
        ({ requestState }: any) => {
          const basic = requestState.metadata?.basicAuth
          if (!basic) return
          const header = requestState.headers?.find((h: Row) => h.key === 'Authorization' && h.value === basic.added)
          if (header) header.value = basic.build().value
        },
        100,
      )
    },
  }
}

export default createAdvancedAuthRunner
