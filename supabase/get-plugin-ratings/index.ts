import { serve } from 'https://deno.land/std@0.168.0/http/server.ts'
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2'

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
}

const cacheHeaders = {
  'Cache-Control': 'public, max-age=300, s-maxage=600, stale-while-revalidate=3600',
}

const MAX_LOOKUP_BATCH = 50
const SLUG_RE = /^[a-z0-9][a-z0-9._-]{0,254}$/i
const VERSION_RE = /^[a-z0-9][a-z0-9._+\-]{0,63}$/i

interface SummaryRow {
  plugin_slug: string
  plugin_version: string
  scan_count: number
  unique_sites: number
  avg_security_score: number | null
  avg_critical: number
  avg_high: number
  avg_medium: number
  avg_low: number
  avg_cve_count: number
  avg_ast_count: number
  avg_source_count: number
  avg_js_count: number
  consensus_risk_level: 'green' | 'yellow' | 'red'
  top_impact_categories: string[] | null
  latest_scanner_version: string | null
  last_scanned_at: string | null
}

function jsonResponse(payload: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { ...corsHeaders, 'Content-Type': 'application/json', ...extraHeaders },
  })
}

function formatSummary(
  matchType: 'exact' | 'stale_version',
  requestedVersion: string,
  row: SummaryRow
) {
  return {
    match_type: matchType,
    requested_version: requestedVersion,
    scanned_version: row.plugin_version,
    risk_level: row.consensus_risk_level,
    avg_security_score: row.avg_security_score !== null ? Number(row.avg_security_score) : null,
    counts: {
      critical: Number(row.avg_critical ?? 0),
      high: Number(row.avg_high ?? 0),
      medium: Number(row.avg_medium ?? 0),
      low: Number(row.avg_low ?? 0),
      cve: Number(row.avg_cve_count ?? 0),
      ast: Number(row.avg_ast_count ?? 0),
      source: Number(row.avg_source_count ?? 0),
      js: Number(row.avg_js_count ?? 0),
    },
    top_impact_categories: Array.isArray(row.top_impact_categories) ? row.top_impact_categories : [],
    scan_count: Number(row.scan_count ?? 0),
    unique_sites: Number(row.unique_sites ?? 0),
    last_scanned_at: row.last_scanned_at ?? null,
  }
}

function formatUnscanned(requestedVersion: string) {
  return {
    match_type: 'unscanned' as const,
    requested_version: requestedVersion,
    scanned_version: null,
    risk_level: 'unknown' as const,
    avg_security_score: null,
    counts: {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      cve: 0,
      ast: 0,
      source: 0,
      js: 0,
    },
    top_impact_categories: [],
    scan_count: 0,
    unique_sites: 0,
    last_scanned_at: null,
  }
}

serve(async (req) => {
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: corsHeaders })
  }

  if (req.method !== 'POST') {
    return jsonResponse({ error: 'Method not allowed' }, 405)
  }

  let body: { plugins?: unknown }
  try {
    const parsed = await req.json()
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return jsonResponse({ error: 'Invalid JSON payload' }, 400)
    }
    body = parsed as { plugins?: unknown }
  } catch {
    return jsonResponse({ error: 'Malformed JSON body' }, 400)
  }

  if (!Array.isArray(body.plugins)) {
    return jsonResponse({ error: 'plugins must be an array' }, 400)
  }

  if (body.plugins.length === 0) {
    return jsonResponse({ ratings: {} }, 200, cacheHeaders)
  }

  if (body.plugins.length > MAX_LOOKUP_BATCH) {
    return jsonResponse({ error: `Batch size exceeds limit of ${MAX_LOOKUP_BATCH}` }, 400)
  }

  const requested = new Map<string, string>()
  for (let i = 0; i < body.plugins.length; i++) {
    const item = body.plugins[i]
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      return jsonResponse({ error: `Invalid plugin entry at index ${i}` }, 400)
    }
    const rawSlug = (item as Record<string, unknown>).slug
    const rawVersion = (item as Record<string, unknown>).version
    const slug = typeof rawSlug === 'string' ? rawSlug.trim().toLowerCase() : ''
    const version = typeof rawVersion === 'string' ? rawVersion.trim() : ''

    if (!SLUG_RE.test(slug)) {
      return jsonResponse({ error: `Invalid slug at plugins[${i}]` }, 400)
    }
    if (version !== '' && !VERSION_RE.test(version)) {
      return jsonResponse({ error: `Invalid version at plugins[${i}]` }, 400)
    }
    requested.set(slug, version)
  }

  try {
    const supabase = createClient(
      Deno.env.get('SUPABASE_URL') ?? '',
      Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? ''
    )

    const exactPairs = Array.from(requested.entries()).filter(([, version]) => version !== '')
    const exactBySlug = new Map<string, SummaryRow>()

    if (exactPairs.length > 0) {
      const orFilter = exactPairs
        .map(([slug, version]) => `and(plugin_slug.eq.${slug},plugin_version.eq.${version})`)
        .join(',')

      const { data: exactRows, error: exactError } = await supabase
        .from('plugin_version_security_summary')
        .select('*')
        .or(orFilter)

      if (exactError) {
        throw exactError
      }

      for (const row of (exactRows ?? []) as SummaryRow[]) {
        exactBySlug.set(row.plugin_slug, row)
      }
    }

    const unmatchedSlugs = Array.from(requested.keys()).filter((slug) => !exactBySlug.has(slug))
    const latestBySlug = new Map<string, SummaryRow>()

    if (unmatchedSlugs.length > 0) {
      const { data: latestRows, error: latestError } = await supabase
        .from('plugin_latest_security_summary')
        .select('*')
        .in('plugin_slug', unmatchedSlugs)

      if (latestError) {
        throw latestError
      }

      for (const row of (latestRows ?? []) as SummaryRow[]) {
        latestBySlug.set(row.plugin_slug, row)
      }
    }

    const ratings: Record<string, ReturnType<typeof formatSummary> | ReturnType<typeof formatUnscanned>> = {}
    for (const [slug, version] of requested.entries()) {
      const exactRow = exactBySlug.get(slug)
      if (exactRow) {
        ratings[slug] = formatSummary('exact', version, exactRow)
        continue
      }

      const latestRow = latestBySlug.get(slug)
      if (latestRow) {
        ratings[slug] = formatSummary('stale_version', version, latestRow)
        continue
      }

      ratings[slug] = formatUnscanned(version)
    }

    return jsonResponse({ ratings }, 200, cacheHeaders)
  } catch (err) {
    return jsonResponse({ error: (err as Error).message }, 500)
  }
})
