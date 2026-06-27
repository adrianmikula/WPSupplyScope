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
    const { packages, wp_version, php_version, patch_channel = 'free' } = body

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
      .eq('status', 'published')
      .in('library_name', packageNames)

    if (error) {
      throw error
    }

    const result: any[] = []
    for (const patch of patches ?? []) {
      const pkg = packages.find((p: any) => p.name === patch.library_name)
      if (!pkg) continue

      const files = patch.files ? (patch.files as any[]).map((f: any) => ({
        path:           f.path ?? '',
        type:           f.type ?? 'replace',
        diff:           f.diff ?? '',
        content:        f.content ?? '',
        expected_hash:  f.expected_hash ?? '',
        source_version: f.source_version ?? '',
      })) : []

      result.push({
        patch_id:      patch.patch_id,
        cve_id:        patch.cve_id,
        library:       patch.library_name,
        plugin:        pkg.plugin ?? pkg.name,
        files:         files,
        upgrade_priority: patch.upgrade_priority ?? true,
        patched_version: patch.patched_version ?? null,
        failure_rate:  patch.failure_rate ?? 0,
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

    if (packages.length > 0 && result.length >= 0) {
      const today = new Date().toISOString().slice(0, 10)
      for (const pkg of packages) {
        const pluginSlug = pkg.plugin ? pkg.plugin.split('/')[0] : 'unknown'
        const version = pkg.version ?? 'unknown'
        try {
          await supabase.rpc('increment_poll_counter', {
            p_wp_version: wp_version ?? 'unknown',
            p_plugin_slug: pluginSlug,
            p_plugin_version: version,
            p_poll_date: today,
          })
        } catch {
          // silent: telemetry failures must not break patch delivery
        }
      }
    }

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

