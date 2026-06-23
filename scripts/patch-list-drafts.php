<?php
require_once __DIR__ . '/lib/env.php';
require_once __DIR__ . '/lib/supabase.php';

$result = sb_query('security_patches', 'status=eq.draft&select=cve_id,library_name,status,files,created_at,severity,affected_versions');
if ($result['code'] !== 200 || empty($result['body'])) {
    fwrite(STDERR, "No draft security_patches found\n");
    exit(1);
}

$headers = ['cve_id', 'library', 'severity', 'affected', 'status', 'files_count', 'created_at'];
$rows = [];
foreach ($result['body'] as $row) {
    $rows[] = [
        $row['cve_id'] ?? '',
        $row['library_name'] ?? '',
        $row['severity'] ?? '',
        $row['affected_versions'] ?? '',
        $row['status'] ?? '',
        is_array($row['files'] ?? null) ? count($row['files']) : 0,
        $row['created_at'] ?? '',
    ];
}

$widths = array_map(function ($col) use ($headers, $rows) {
    $max = strlen($col);
    foreach ($rows as $row) {
        $max = max($max, strlen($row[$col] ?? ''));
    }
    return $max + 2;
}, array_keys($headers));

foreach ($headers as $i => $h) {
    printf("%-{$widths[$i]}s", $h);
}
echo "\n";

foreach ($widths as $w) {
    echo str_repeat('-', $w);
}
echo "\n";

foreach ($rows as $row) {
    foreach ($row as $i => $cell) {
        printf("%-{$widths[$i]}s", $cell);
    }
    echo "\n";
}
