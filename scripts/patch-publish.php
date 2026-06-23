<?php
require_once __DIR__ . '/lib/env.php';
require_once __DIR__ . '/lib/supabase.php';

$options = getopt('', ['cve::']);
$cveId = $options['cve'] ?? null;

if (!$cveId) {
    fwrite(STDERR, "Missing required --cve argument\n");
    exit(1);
}

$result = sb_query('security_patches', 'cve_id=eq.' . urlencode($cveId) . '&select=*');
if ($result['code'] !== 200 || empty($result['body'])) {
    fwrite(STDERR, "Draft not found for CVE: $cveId\n");
    exit(1);
}

$patch = $result['body'][0];
if ($patch['status'] !== 'draft') {
    fwrite(STDERR, "Patch $cveId is not in draft status (current: {$patch['status']})\n");
    exit(1);
}

$updateResult = sb_update('security_patches', 'cve_id', $cveId, [
    'status' => 'published',
]);

if ($updateResult['code'] !== 200 && $updateResult['code'] !== 204) {
    fwrite(STDERR, "Failed to publish patch: " . print_r($updateResult, true) . "\n");
    exit(1);
}

fwrite(STDOUT, "Published: $cveId\n");
exit(0);
