<?php
require_once __DIR__ . '/lib/env.php';
require_once __DIR__ . '/lib/supabase.php';

$options = getopt('', ['cve::', 'conversion::', 'min-apps::']);
$cveId          = $options['cve'] ?? null;
$conversionPct  = isset($options['conversion']) ? (int) $options['conversion'] : 100;
$minApplications = isset($options['min-apps']) ? (int) $options['min-apps'] : 200;

if (!$cveId) {
    fwrite(STDERR, "Missing required --cve argument\n");
    exit(1);
}

if ($conversionPct < 0 || $conversionPct > 100) {
    fwrite(STDERR, "Invalid conversion percentage (0-100 required)\n");
    exit(1);
}

$result = sb_query('security_patches', 'cve_id=eq.' . urlencode($cveId) . '&select=*');
if ($result['code'] !== 200 || empty($result['body'])) {
    fwrite(STDERR, "Patch not found for CVE: $cveId\n");
    exit(1);
}

$patch = $result['body'][0];

if ($patch['status'] !== 'draft') {
    fwrite(STDERR, "Patch $cveId is in status '{$patch['status']}' — only draft patches can be moved to trial\n");
    exit(1);
}

$updateResult = sb_update('security_patches', 'cve_id', $cveId, [
    'status' => 'trial',
]);

if ($updateResult['code'] !== 200 && $updateResult['code'] !== 204) {
    fwrite(STDERR, "Failed to update patch status: " . print_r($updateResult, true) . "\n");
    exit(1);
}

$trialResult = sb_insert('patch_trials', [
    'patch_id'             => $patch['patch_id'],
    'trial_conversion_pct' => $conversionPct,
    'min_applications'     => $minApplications,
]);

if ($trialResult['code'] !== 201 && $trialResult['code'] !== 200) {
    fwrite(STDERR, "Warning: patch status updated but trial record creation failed: " . print_r($trialResult, true) . "\n");
}

fwrite(STDOUT, "Patch $cveId moved to trial\n");
fwrite(STDOUT, "  Conversion: {$conversionPct}% of free-tier sites\n");
fwrite(STDOUT, "  Min applications before auto-eval: {$minApplications}\n");
exit(0);
