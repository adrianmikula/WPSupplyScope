<?php
require_once __DIR__ . '/lib/env.php';
require_once __DIR__ . '/lib/supabase.php';

$options = getopt('', ['cve::', 'reason::']);
$cveId   = $options['cve'] ?? null;
$reason  = isset($options['reason']) ? $options['reason'] : 'manual_withdraw';

if (!$cveId) {
    fwrite(STDERR, "Missing required --cve argument\n");
    exit(1);
}

$result = sb_query('security_patches', 'cve_id=eq.' . urlencode($cveId) . '&select=*');
if ($result['code'] !== 200 || empty($result['body'])) {
    fwrite(STDERR, "Patch not found for CVE: $cveId\n");
    exit(1);
}

$patch = $result['body'][0];

if ($patch['status'] === 'withdrawn') {
    fwrite(STDOUT, "Patch $cveId is already withdrawn\n");
    exit(0);
}

$updateData = array(
    'status'       => 'withdrawn',
    'evaluated_at' => date( 'c' ),
);

if (isset($patch['patched_version']) && !empty($patch['patched_version'])) {
    $updateResult = sb_update('patch_plugin_versions', 'patch_id', $patch['patch_id'], [
        'is_applicable' => false,
    ]);
}

$updateResult = sb_update('security_patches', 'cve_id', $cveId, $updateData);

if ($updateResult['code'] !== 200 && $updateResult['code'] !== 204) {
    fwrite(STDERR, "Failed to withdraw patch: " . print_r($updateResult, true) . "\n");
    exit(1);
}

fwrite(STDOUT, "Patch $cveId withdrawn\n");
fwrite(STDOUT, "  Previous status: {$patch['status']}\n");
fwrite(STDOUT, "  Reason: $reason\n");
exit(0);
