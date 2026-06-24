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
    const {
      patch_id,
      outcome,
      plugin_slug,
      plugin_version,
      wp_version,
      php_version,
      site_env_hash,
      failure_reason,
      was_trial,
    } = body

    if (!patch_id || !outcome || !plugin_slug) {
      return new Response(JSON.stringify({ error: 'Missing required fields' }), {
        headers: { ...corsHeaders, 'Content-Type': 'application/json' },
        status: 400,
      })
    }

    const supabase = createClient(
      Deno.env.get('SUPABASE_URL') ?? '',
      Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? ''
    )

    const { error } = await supabase.from('patch_outcomes').insert({
      patch_id,
      outcome,
      plugin_slug,
      plugin_version: plugin_version ?? null,
      wp_version: wp_version ?? null,
      php_version: php_version ?? null,
      site_env_hash: site_env_hash ?? null,
      failure_reason: failure_reason ?? null,
      was_trial: was_trial ?? false,
    })

    if (error) {
      throw error
    }

    return new Response(JSON.stringify({ ok: true }), {
      headers: { ...corsHeaders, 'Content-Type': 'application/json' },
    })
  } catch (err) {
    return new Response(JSON.stringify({ error: (err as Error).message }), {
      headers: { ...corsHeaders, 'Content-Type': 'application/json' },
      status: 500,
    })
  }
})
