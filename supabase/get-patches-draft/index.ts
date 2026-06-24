import { serve } from 'https://deno.land/std@0.168.0/http/server.ts'
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2'

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
}

serve(async (req) => {
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: corsHeaders })
  }

  try {
    const body = await req.json()
    const { packages, wp_version, php_version } = body

    if (!Array.isArray(packages) || packages.length === 0) {
      return new Response(JSON.stringify({ patches: [] }), {
        headers: { ...corsHeaders, 'Content-Type': 'application/json', 'X-Signature-Ed25519': '' },
        status: 200,
      })
    }

    const supabase = createClient(
      Deno.env.get('SUPABASE_URL') ?? '',
      Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? ''
    )

    const packageNames = packages.map((p: any) => p.name)

    const { data: patches, error } = await supabase
      .from('security_patches')
      .select('*')
      .eq('status', 'draft')
      .in('library_name', packageNames)

    if (error) {
      throw error
    }

    const result: any[] = []
    for (const patch of patches ?? []) {
      const pkg = packages.find((p: any) => p.name === patch.library_name)
      if (!pkg) continue

      if (pkg.version && patch.library_version && pkg.version !== patch.library_version) {
        continue
      }

      const files = parse_files(patch.files)

      result.push({
        patch_id:      patch.patch_id,
        cve_id:        patch.cve_id,
        library:       patch.library_name,
        plugin:        pkg.plugin ?? '',
        files:         files,
        upgrade_priority: patch.upgrade_priority ?? true,
        patched_version: patch.patched_version ?? null,
        upgrade_failed: patch.upgrade_failed ?? false,
      })
    }

    const responseBody = JSON.stringify({ patches: result })
    const encoder = new TextEncoder()
    const keyData = encoder.encode(Deno.env.get('ED25519_PRIVATE_KEY') ?? '')
    const key = await crypto.subtle.importKey(
      'raw', keyData, { name: 'Ed25519' }, false, ['sign']
    )
    const signature = await crypto.subtle.sign('Ed25519', key, encoder.encode(responseBody))
    const signatureB64 = btoa(String.fromCharCode(...new Uint8Array(signature)))

    return new Response(responseBody, {
      headers: {
        ...corsHeaders,
        'Content-Type': 'application/json',
        'X-Signature-Ed25519': signatureB64,
      },
    })
  } catch (err) {
    return new Response(JSON.stringify({ error: (err as Error).message }), {
      headers: { ...corsHeaders, 'Content-Type': 'application/json' },
      status: 500,
    })
  }
})

function parse_files(raw: any): any[] {
  if (!raw || !Array.isArray(raw)) return []
  return raw.map((f: any) => ({
    path:           f.path ?? '',
    type:           f.type ?? 'replace',
    diff:           f.diff ?? '',
    content:        f.content ?? '',
    expected_hash:  f.expected_hash ?? '',
    source_version: f.source_version ?? '',
  }))
}
