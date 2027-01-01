import { serve } from 'https://deno.land/std@0.168.0/http/server.ts'
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2'

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
}

const MAX_BATCH_SIZE = 100
const SMALLINT_MAX = 32767

const VALID_RISK_LEVELS = new Set(['green', 'yellow', 'red'])

const VALID_IMPACT_CATEGORIES = new Set([
  'account_access',
  'data_leak',
  'financial_theft',
  'ransomware',
  'outage',
  'defacement',
  'supply_chain',
])

const ALLOWED_TOP_LEVEL_KEYS = new Set([
  'plugins',
  'site_env_hash',
  'scanner_version',
  'wp_version',
  'php_version',
])

const ALLOWED_PLUGIN_KEYS = new Set([
  'plugin_slug',
  'plugin_version',
  'risk_level',
  'security_score',
  'critical_count',
  'high_count',
  'medium_count',
  'low_count',
  'cve_count',
  'ast_count',
  'source_count',
  'js_count',
  'top_impact_categories',
  'summary_payload',
])

const FORBIDDEN_PII_KEYS = new Set([
  'url',
  'site_url',
  'home_url',
  'file',
  'file_path',
  'filepath',
  'path',
  'secret',
  'secrets',
  'token',
  'password',
  'api_key',
  'apikey',
  'snippet',
  'code',
  'source_code',
  'email',
  'ip',
  'ip_address',
  'user',
  'username',
  'hostname',
  'domain',
])

const SLUG_RE = /^[a-z0-9][a-z0-9._-]{0,254}$/i
const VERSION_RE = /^[a-z0-9][a-z0-9._+\-]{0,63}$/i
const HASH_RE = /^[a-f0-9]{16,64}$/i

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { ...corsHeaders, 'Content-Type': 'application/json' },
  })
}

function clampSmallInt(value: unknown): number {
  const n = typeof value === 'number' ? value : Number(value)
  if (!Number.isFinite(n) || n <= 0) return 0
  return Math.min(SMALLINT_MAX, Math.floor(n))
}

function clampScore(value: unknown): number | null {
  if (value === null || value === undefined || value === '') return null
  const n = typeof value === 'number' ? value : Number(value)
  if (!Number.isFinite(n)) return null
  const clamped = Math.max(0, Math.min(100, n))
  return Math.round(clamped * 100) / 100
}

function sanitizeShortString(value: unknown, maxLen: number): string | null {
  if (typeof value !== 'string') return null
  const trimmed = value.trim()
  if (!trimmed) return null
  return trimmed.slice(0, maxLen)
}

function containsForbiddenKey(value: unknown, depth = 0): string | null {
  if (depth > 5 || value === null || typeof value !== 'object') return null
  if (Array.isArray(value)) {
    for (const item of value) {
      const hit = containsForbiddenKey(item, depth + 1)
      if (hit) return hit
    }
    return null
  }
  for (const [key, nested] of Object.entries(value as Record<string, unknown>)) {
    if (FORBIDDEN_PII_KEYS.has(key.toLowerCase())) {
      return key
    }
    const hit = containsForbiddenKey(nested, depth + 1)
    if (hit) return hit
  }
  return null
}

serve(async (req) => {
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: corsHeaders })
  }

  if (req.method !== 'POST') {
    return jsonResponse({ error: 'Method not allowed' }, 405)
  }

  let body: Record<string, unknown>
  try {
    const parsed = await req.json()
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return jsonResponse({ error: 'Invalid JSON payload' }, 400)
    }
    body = parsed as Record<string, unknown>
  } catch {
    return jsonResponse({ error: 'Malformed JSON body' }, 400)
  }

  for (const key of Object.keys(body)) {
    if (!ALLOWED_TOP_LEVEL_KEYS.has(key)) {
      return jsonResponse({ error: `Unexpected field: ${key}` }, 400)
    }
  }

  const { plugins, site_env_hash, scanner_version, wp_version, php_version } = body

  if (typeof site_env_hash !== 'string' || !HASH_RE.test(site_env_hash)) {
    return jsonResponse({ error: 'Invalid or missing site_env_hash' }, 400)
  }

  if (typeof scanner_version !== 'string' || !VERSION_RE.test(scanner_version.trim()) || scanner_version.trim().length > 32) {
    return jsonResponse({ error: 'Invalid or missing scanner_version' }, 400)
  }

  if (!Array.isArray(plugins) || plugins.length === 0) {
    return jsonResponse({ error: 'plugins must be a non-empty array' }, 400)
  }

  if (plugins.length > MAX_BATCH_SIZE) {
    return jsonResponse({ error: `Batch size exceeds limit of ${MAX_BATCH_SIZE}` }, 400)
  }

  const cleanScannerVersion = scanner_version.trim()
  const cleanWpVersion = sanitizeShortString(wp_version, 16)
  const cleanPhpVersion = sanitizeShortString(php_version, 16)
  const nowIso = new Date().toISOString()

  const dedupedRows = new Map<string, Record<string, unknown>>()

  for (let i = 0; i < plugins.length; i++) {
    const item = plugins[i]
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      return jsonResponse({ error: `Invalid plugin entry at index ${i}` }, 400)
    }

    const record = item as Record<string, unknown>
    for (const key of Object.keys(record)) {
      if (!ALLOWED_PLUGIN_KEYS.has(key)) {
        return jsonResponse({ error: `Unexpected field "${key}" at plugins[${i}]` }, 400)
      }
    }

    const slug = typeof record.plugin_slug === 'string' ? record.plugin_slug.trim().toLowerCase() : ''
    const version = typeof record.plugin_version === 'string' ? record.plugin_version.trim() : ''
    const riskLevel = typeof record.risk_level === 'string' ? record.risk_level.trim().toLowerCase() : ''

    if (!SLUG_RE.test(slug)) {
      return jsonResponse({ error: `Invalid plugin_slug at plugins[${i}]` }, 400)
    }
    if (!VERSION_RE.test(version)) {
      return jsonResponse({ error: `Invalid plugin_version at plugins[${i}]` }, 400)
    }
    if (!VALID_RISK_LEVELS.has(riskLevel)) {
      return jsonResponse({ error: `Invalid risk_level at plugins[${i}]` }, 400)
    }

    const categoriesRaw = Array.isArray(record.top_impact_categories) ? record.top_impact_categories : []
    const categories: string[] = []
    for (const cat of categoriesRaw) {
      if (typeof cat === 'string' && VALID_IMPACT_CATEGORIES.has(cat) && !categories.includes(cat)) {
        categories.push(cat)
      }
    }

    let summaryPayload: Record<string, unknown> = {}
    if (record.summary_payload !== undefined) {
      if (!record.summary_payload || typeof record.summary_payload !== 'object' || Array.isArray(record.summary_payload)) {
        return jsonResponse({ error: `summary_payload must be an object at plugins[${i}]` }, 400)
      }
      const forbidden = containsForbiddenKey(record.summary_payload)
      if (forbidden) {
        return jsonResponse({ error: `Forbidden PII/secret field "${forbidden}" in summary_payload at plugins[${i}]` }, 400)
      }
      summaryPayload = record.summary_payload as Record<string, unknown>
    }

    const dedupeKey = `${slug}\0${version}`
    dedupedRows.set(dedupeKey, {
      plugin_slug: slug,
      plugin_version: version,
      scanner_version: cleanScannerVersion,
      site_env_hash: site_env_hash.toLowerCase(),
      wp_version: cleanWpVersion,
      php_version: cleanPhpVersion,
      risk_level: riskLevel,
      security_score: clampScore(record.security_score),
      critical_count: clampSmallInt(record.critical_count),
      high_count: clampSmallInt(record.high_count),
      medium_count: clampSmallInt(record.medium_count),
      low_count: clampSmallInt(record.low_count),
      cve_count: clampSmallInt(record.cve_count),
      ast_count: clampSmallInt(record.ast_count),
      source_count: clampSmallInt(record.source_count),
      js_count: clampSmallInt(record.js_count),
      top_impact_categories: categories,
      summary_payload: summaryPayload,
      scanned_at: nowIso,
    })
  }

  try {
    const supabase = createClient(
      Deno.env.get('SUPABASE_URL') ?? '',
      Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? ''
    )

    const rows = Array.from(dedupedRows.values())
    const { error } = await supabase
      .from('plugin_scan_results')
      .upsert(rows, {
        onConflict: 'plugin_slug,plugin_version,site_env_hash,scanner_version',
      })

    if (error) {
      throw error
    }

    return jsonResponse({ ok: true, ingested: rows.length }, 200)
  } catch (err) {
    return jsonResponse({ error: (err as Error).message }, 500)
  }
})
