<?php
require_once __DIR__ . '/lib/env.php';
require_once __DIR__ . '/lib/supabase.php';

function print_status_table(array $rows): void {
    $headers = array( 'patch_id', 'status', 'total', 'failures', 'failure_rate', 'unique_sites' );
    $widths  = array( 24, 10, 8, 9, 13, 13 );
    foreach ( $headers as $i => $h ) {
        printf( "%-{$widths[$i]}s ", strtoupper( $h ) );
    }
    echo "\n";
    echo str_repeat( '-', array_sum( $widths ) + count( $widths ) ) . "\n";

    foreach ( $rows as $row ) {
        printf( "%-24s ", substr( $row['patch_id'], 0, 24 ) );
        printf( "%-10s ", $row['status'] );
        printf( "%8s ", $row['total_applications'] ?? 0 );
        printf( "%9s ", $row['failures'] ?? 0 );
        printf( "%13s ", number_format( $row['failure_rate'] ?? 0, 4 ) );
        printf( "%13s ", $row['unique_sites'] ?? 0 );
        echo "\n";
    }
}

$options   = getopt('', ['cve::', 'all']);
$cveId     = $options['cve'] ?? null;
$showAll   = isset($options['all']);

if ($cveId) {
    $result = sb_query('security_patches', 'cve_id=eq.' . urlencode($cveId) . '&select=*');
    if ($result['code'] !== 200 || empty($result['body'])) {
        fwrite(STDERR, "Patch not found for CVE: $cveId\n");
        exit(1);
    }
    $patch = $result['body'][0];

    $stabilityResult = sb_query('patch_stability', 'patch_id=eq.' . urlencode($patch['patch_id']) . '&select=*');
    $stability = $stabilityResult['code'] === 200 && !empty($stabilityResult['body'])
        ? $stabilityResult['body'][0]
        : array();

    $failuresResult = sb_query('patch_plugin_failures', 'patch_id=eq.' . urlencode($patch['patch_id']) . '&select=*');
    $failures = ($failuresResult['code'] === 200 && !empty($failuresResult['body']))
        ? $failuresResult['body']
        : array();

    echo "=== Patch: {$patch['patch_id']} ===\n";
    echo "  CVE:            {$patch['cve_id']}\n";
    echo "  Library:        {$patch['library_name']}\n";
    echo "  Status:         {$patch['status']}\n";
    echo "  Source version: {$patch['library_version']}\n";
    echo "  Patched ver:    " . ($patch['patched_version'] ?? 'N/A') . "\n";
    echo "  Created:        {$patch['created_at']}\n";
    echo "\n";

    echo "--- Stability ---\n";
    printf( "  Total applications: %d\n", $stability['total_applications'] ?? 0 );
    printf( "  Failures:           %d\n", $stability['failures'] ?? 0 );
    printf( "  Failure rate:       %.4f\n", $stability['failure_rate'] ?? 0 );
    printf( "  Unique sites:       %d\n", $stability['unique_sites'] ?? 0 );
    echo "\n";

    if (!empty($failures)) {
        echo "--- Per-plugin-per-WP-version breakdown ---\n";
        foreach ($failures as $f) {
            printf(
                "  %-30s  ver=%-12s wp=%-10s  attempts=%d  failures=%d\n",
                substr($f['plugin_slug'], 0, 30),
                $f['plugin_version'],
                $f['wp_version'],
                $f['attempts'],
                $f['failures']
            );
        }
    }

    exit(0);
}

$patchesResult = sb_query('security_patches', 'select=patch_id,status,library_name,created_at&order=created_at.desc');
if ($patchesResult['code'] !== 200 || empty($patchesResult['body'])) {
    fwrite(STDERR, "No patches found\n");
    exit(1);
}

$allRows = array();
foreach ($patchesResult['body'] as $p) {
    $stabilityResult = sb_query(
        'patch_stability',
        'patch_id=eq.' . urlencode($p['patch_id']) . '&select=total_applications,failures,failure_rate,unique_sites'
    );

    $stability = array();
    if ($stabilityResult['code'] === 200 && !empty($stabilityResult['body'])) {
        $stability = $stabilityResult['body'][0];
    }

    $allRows[] = array(
        'patch_id'          => $p['patch_id'],
        'status'            => $p['status'],
        'total_applications'=> $stability['total_applications'] ?? 0,
        'failures'          => $stability['failures'] ?? 0,
        'failure_rate'      => $stability['failure_rate'] ?? 0,
        'unique_sites'      => $stability['unique_sites'] ?? 0,
    );
}

print_status_table($allRows);
