<?php
require_once __DIR__ . '/lib/env.php';
require_once __DIR__ . '/lib/supabase.php';

$options = getopt('', ['cve::', 'all']);
$cveId   = $options['cve'] ?? null;
$showAll = isset($options['all']);

if ($cveId) {
    $trialResult = sb_query('patch_trials', 'patch_id=eq.' . urlencode($cveId) . '&select=*');
    if ($trialResult['code'] !== 200 || empty($trialResult['body'])) {
        fwrite(STDERR, "No trial record found for $cveId\n");
        exit(1);
    }
    $trial = $trialResult['body'][0];

    $failureRate = $trial['trial_applications'] > 0
        ? $trial['trial_failures'] / $trial['trial_applications']
        : 0;

    $readyToPromote = $trial['trial_applications'] >= $trial['min_applications']
        && $failureRate <= $trial['failure_threshold'];

    echo "=== Trial Metrics: $cveId ===\n";
    printf( "  Started:    %s\n", $trial['trial_started_at'] );
    printf( "  Applications: %d (needed: %d)\n", $trial['trial_applications'], $trial['min_applications'] );
    printf( "  Failures:     %d\n", $trial['trial_failures'] );
    printf( "  Failure rate: %.4f (threshold: %.4f)\n", $failureRate, $trial['failure_threshold'] );
    printf( "  Conversion:   %d%%\n", $trial['trial_conversion_pct'] );
    printf( "  Auto-promote: %s\n", $trial['auto_promote'] ? 'yes' : 'no' );
    printf( "  Status:       %s\n", $readyToPromote ? 'READY TO PROMOTE' : 'PENDING' );
    printf( "  Evaluated at: %s\n", $trial['evaluated_at'] ?? 'not yet' );

    exit(0);
}

$trialsResult = sb_query('patch_trials', 'select=*&order=trial_started_at.desc');
if ($trialsResult['code'] !== 200 || empty($trialsResult['body'])) {
    fwrite(STDOUT, "No active trials found\n");
    exit(0);
}

echo str_repeat( '-', 80 ) . "\n";
printf( "%-20s %-12s %-10s %-10s %-12s %-10s\n",
    'PATCH_ID', 'APPS', 'FAILS', 'RATE', 'THRESH', 'STATUS' );
echo str_repeat( '-', 80 ) . "\n";

foreach ($trialsResult['body'] as $t) {
    $rate = $t['trial_applications'] > 0
        ? $t['trial_failures'] / $t['trial_applications']
        : 0;

    $status = 'PENDING';
    if ($t['trial_applications'] >= $t['min_applications']) {
        $status = $rate <= $t['failure_threshold'] ? 'READY' : 'FAIL';
    }
    if (!empty($t['evaluated_at'])) {
        $status = 'EVALUATED';
    }

    printf( "%-20s %-12d %-10d %-12s %-12s %-10s\n",
        substr($t['patch_id'], 0, 20),
        $t['trial_applications'],
        $t['trial_failures'],
        number_format($rate, 4),
        number_format($t['failure_threshold'], 4),
        $status
    );
}

echo "\n";
echo "Use --cve=PATCH_ID to see detailed metrics for a specific trial.\n";
exit(0);
