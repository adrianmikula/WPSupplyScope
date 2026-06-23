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
    fwrite(STDERR, "Patch $cveId is not in draft status\n");
    exit(1);
}

$files = $patch['files'] ?? [];
if (empty($files)) {
    fwrite(STDERR, "No files in draft for $cveId\n");
    exit(1);
}

echo "\n=== Draft Review: $cveId ===\n";
echo "Library: {$patch['library_name']}\n";
echo "Severity: " . ($patch['severity'] ?? 'unknown') . "\n";
echo "Affected: " . ($patch['affected_versions'] ?? $patch['library_version'] ?? '') . "\n";
echo "Patched: {$patch['patched_version']}\n";
echo "Files:\n";

foreach ($files as $idx => $file) {
    echo "  " . ($idx + 1) . ". {$file['path']} ({$file['type']})\n";
    if ($file['type'] === 'replace') {
        echo "     SHA256: {$file['sha256']}\n";
        echo "     Content preview (base64): " . substr($file['content'], 0, 60) . "...\n";
    }
}

echo "\nActions:\n";
echo "  1) Publish\n";
echo "  2) Keep draft\n";
echo "  3) Delete\n";
echo "Choice: ";

$handle = fopen("php://stdin", "r");
$choice = trim(fgets($handle));
fclose($handle);

switch ($choice) {
    case '1':
        sb_update('security_patches', 'cve_id', $cveId, ['status' => 'published']);
        echo "Published: $cveId\n";
        break;
    case '2':
        echo "Kept as draft: $cveId\n";
        break;
    case '3':
        fwrite(STDERR, "Delete not implemented in this review script.\n");
        exit(1);
    default:
        echo "Invalid choice\n";
        exit(1);
}
