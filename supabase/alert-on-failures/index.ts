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
    const webhookUrl = Deno.env.get('SLACK_WEBHOOK_URL')
    if (!webhookUrl) {
      return new Response(JSON.stringify({ error: 'SLACK_WEBHOOK_URL not configured' }), {
        headers: { ...corsHeaders, 'Content-Type': 'application/json' },
        status: 500,
      })
    }

    const supabase = createClient(
      Deno.env.get('SUPABASE_URL') ?? '',
      Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? ''
    )

    const threshold = (parseFloat(Deno.env.get('ALERT_FAILURE_THRESHOLD') ?? '5')) / 100

    const { data: risky, error: riskyError } = await supabase
      .from('stability')
      .select('*')
      .gte('failure_rate', threshold)

    if (riskyError) {
      throw riskyError
    }

    let alertsSent = 0
    for (const patch of risky ?? []) {
      const { data: p } = await supabase
        .from('security_patches')
        .select('cve_id, library_name, alert_threshold_reached')
        .eq('patch_id', patch.patch_id)
        .single()

      if (p?.alert_threshold_reached) continue

      const { data: breakdown } = await supabase
        .from('outcome_stats')
        .select('*')
        .eq('cve_id', p?.cve_id ?? '')

      const envSummary = (breakdown ?? [])
        .filter(e => (e.failure_rate_pct ?? 0) >= threshold * 100)
        .map(e =>
          `• ${e.plugin_slug} ${e.plugin_version} / WP ${e.wp_version}: ` +
          `${e.failure_rate_pct}% failure (${(e.failed_count ?? 0) + (e.rolled_back_count ?? 0)}/${e.total_attempts})`
        )
        .join('\n')

      const message =
        `⚠️ *High patch failure rate*\n` +
        `*Patch:* ${patch.patch_id}\n` +
        `*CVE:* ${p?.cve_id}\n` +
        `*Library:* ${p?.library_name}\n` +
        `*Overall failure rate:* ${patch.failure_rate}%\n` +
        `*Total attempts:* ${patch.total_count}\n\n` +
        `*Per-environment breakdown:*\n${envSummary}\n\n` +
        `Action: review at Supabase DB and consider withdrawing the patch if the fix is incorrect.`

      await fetch(webhookUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text: message, mrkdwn: true }),
      })

      await supabase
        .from('security_patches')
        .update({ alert_sent_at: new Date().toISOString(), alert_threshold_reached: true })
        .eq('patch_id', patch.patch_id)

      alertsSent++
    }

    return new Response(JSON.stringify({ ok: true, alerts_sent: alertsSent }), {
      headers: { ...corsHeaders, 'Content-Type': 'application/json' },
    })
  } catch (err) {
    return new Response(JSON.stringify({ error: (err as Error).message }), {
      headers: { ...corsHeaders, 'Content-Type': 'application/json' },
      status: 500,
    })
  }
})
