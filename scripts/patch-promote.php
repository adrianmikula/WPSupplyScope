<?php
require_once __DIR__ . '/lib/env.php';
require_once __DIR__ . '/lib/supabase.php';

$options = getopt('', ['cve::', 'dry-run']);
$cveId     = $options['cve'] ?? null;
$dryRun    = isset($options['dry-run']);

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

if ($patch['status'] !== 'trial') {
    fwrite(STDERR, "Patch $cveId is not in trial status (currently: {$patch['status']})\n");
    exit(1);
}

$trialResult = sb_query('patch_trials', 'patch_id=eq.' . urlencode($patch['patch_id']) . '&select=*');
if ($trialResult['code'] !== 200 || empty($trialResult['body'])) {
    fwrite(STDERR, "No trial record found for $cveId\n");
    exit(1);
}

$trial = $trialResult['body'][0];

$trialApps   = (int) ($trial['trial_applications'] ?? 0);
$trialFails  = (int) ($trial['trial_failures'] ?? 0);
$minApps     = (int) ($trial['min_applications'] ?? 200);
$threshold   = (float) ($trial['failure_threshold'] ?? 0.02);

$failureRate = $trialApps > 0 ? ($trialFails / $trialApps) : 0.0;

$canPromote = $trialApps >= $minApps && $failureRate <= $threshold;
$newStatus  = $canPromote ? 'stable' : 'unstable';

fwrite(STDOUT, "Evaluating trial for $cveId\n");
fwrite(STDOUT, "  Applications: $trialApps (min: $minApps)\n");
fwrite(STDOUT, "  Failures:      $trialFails\n");
fwrite(STDOUT, "  Failure rate:  " . number_format($failureRate * 100, 2) . "% (threshold: " . number_format($threshold * 100, 2) . "%)\n");
fwrite(STDOUT, "  → " . ($canPromote ? "PROMOTE" : "DEMOTE") . " to '$newStatus'\n");

if ($dryRun) {
    fwrite(STDOUT, "(dry-run, no changes made)\n");
    exit(0);
}

if (!$trial['auto_promote']) {
    fwrite(STDERR, "Auto-promote disabled for this trial. Use patch-promote --cve manually instead.\n");
    exit(0);
}

$updateData = array(
    'status'        => $newStatus,
    'evaluated_at'  => date( 'c' ),
);

$updateResult = sb_update('security_patches', 'cve_id', $cveId, $updateData);

if ($updateResult['code'] !== 200 && $updateResult['code'] !== 204) {
    fwrite(STDERR, "Failed to update patch status: " . print_r($updateResult, true) . "\n");
    exit(1);
}

$trialUpdateResult = sb_update('patch_trials', 'patch_id', $patch['patch_id'], [
    'evaluated_at' => date( 'c' ),
]);

fwrite(STDOUT, "Patch $cveId automatically $newStatus\n");
exit(0);
