<?php
require_once __DIR__ . '/lib/env.php';
require_once __DIR__ . '/lib/supabase.php';

$result = sb_request('POST', 'rpc/rollup_poll_counters');
if ($result['code'] >= 200 && $result['code'] < 300) {
    fwrite(STDOUT, "Rollup complete\n");
    exit(0);
} else {
    fwrite(STDERR, "Rollup failed: HTTP {$result['code']}\n");
    if (!empty($result['body']['message'])) {
        fwrite(STDERR, $result['body']['message'] . "\n");
    }
    exit(1);
}
