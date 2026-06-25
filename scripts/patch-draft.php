<?php
require_once __DIR__ . '/lib/env.php';
require_once __DIR__ . '/lib/supabase.php';
require_once __DIR__ . '/lib/openrouter.php';
require_once __DIR__ . '/lib/packagist.php';
require_once __DIR__ . '/lib/semver.php';

$options = getopt('', ['cve::', 'model::', 'force-llm']);
$cveId = $options['cve'] ?? null;
$model = $options['model'] ?? 'openai/gpt-4o-mini';
$forceLlm = isset($options['force-llm']);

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

$libraryName   = $patch['library_name'];
$libraryVersion = $patch['library_version'];
$patchedVersion = $patch['patched_version'];

$vendorSlashPackage = $libraryName;
$vendor = null;
$package = null;

if (strpos($vendorSlashPackage, '/') !== false) {
    [$vendor, $package] = explode('/', $vendorSlashPackage, 2);
}

if (!$vendor || !$package) {
    fwrite(STDERR, "Invalid library_name format (expected vendor/package): $libraryName\n");
    exit(1);
}

if ( ! $forceLlm && $patchedVersion ) {
    $statusUpdate = [
        'status'             => 'draft',
        'remediation_type'   => 'vendor_replace_archive',
        'upgrade_failed'     => false,
        'upgrade_failure_reason' => null,
        'upgrade_metadata'   => [
            'package_name'     => $libraryName,
            'old_version'      => $libraryVersion,
            'new_version'      => $patchedVersion,
            'dist_url'         => '',
            'dist_shasum'      => '',
            'replaced_paths'   => [],
            'autoload_changed' => false,
        ],
        'composer_contract'  => null,
        'affected_package_paths' => [],
        'files'              => null,
        'upgrade_priority'   => true,
    ];

    $updateResult = sb_update('security_patches', 'cve_id', $cveId, $statusUpdate);

    if ($updateResult['code'] !== 200 && $updateResult['code'] !== 204) {
        fwrite(STDERR, "Failed to update patch: " . print_r($updateResult, true) . "\n");
        exit(1);
    }

    fwrite(STDOUT, "Draft updated for $cveId: upgrade-capable (patched_version=$patchedVersion)\n");
    exit(0);
}

if ( $forceLlm && $patchedVersion ) {
    $statusUpdate = [
        'status'           => 'draft',
        'remediation_type' => 'vendor_replace_archive',
        'upgrade_failed'   => true,
        'upgrade_failure_reason' => 'compatibility_issues',
    ];

    $updateResult = sb_update('security_patches', 'cve_id', $cveId, $statusUpdate);

    if ($updateResult['code'] !== 200 && $updateResult['code'] !== 204) {
        fwrite(STDERR, "Failed to update patch: " . print_r($updateResult, true) . "\n");
        exit(1);
    }
}

if (!$libraryVersion) {
    fwrite(STDERR, "No patched_version and no library_version for $cveId; cannot generate patch\n");
    exit(1);
}

$tmpDir = sys_get_temp_dir() . '/wpids_draft_' . preg_replace('/[^a-z0-9_-]/i', '_', $cveId) . '_' . uniqid();

try {
    $extractDir = fetch_packagist_dist_tarball($vendor, $package, $libraryVersion, $tmpDir);
} catch (Exception $e) {
    fwrite(STDERR, "Packagist tarball error for $libraryName@$libraryVersion: " . $e->getMessage() . "\n");
    fwrite(STDERR, "Unsupported source: cannot generate patch without accessible tarball\n");

    $unsupportedUpdate = sb_update('security_patches', 'cve_id', $cveId, [
        'status'        => 'draft',
        'upgrade_failed' => true,
        'upgrade_failure_reason' => 'unsupported_source',
    ]);

    if ($unsupportedUpdate['code'] !== 200 && $unsupportedUpdate['code'] !== 204) {
        fwrite(STDERR, "Warning: failed to mark unsupported_source: " . print_r($unsupportedUpdate, true) . "\n");
    }

    exit(1);
}

$phpFiles = packagist_php_files($extractDir);

if (empty($phpFiles)) {
    fwrite(STDERR, "No PHP files found in tarball for $cveId\n");
    exit(1);
}

$files = [];

foreach ($phpFiles as $phpFile) {
    $filePath = $phpFile['path'];
    $fileContent = $phpFile['content'];

    if (empty($fileContent) || strlen($fileContent) < 10) {
        continue;
    }

    $prompt = <<<PROMPT
You are a security patch author. The following PHP file is from $libraryName version $libraryVersion and is known to be vulnerable to CVE $cveId.

Library: $libraryName
Version: $libraryVersion

Here is the VULNERABLE source code for `$filePath`:

--- BEGIN VULNERABLE FILE ---
$fileContent
--- END VULNERABLE FILE ---

Generate the complete, valid PHP source code that fixes the vulnerability in this file.
Output ONLY the raw PHP file contents. Do NOT add commentary, markdown, or explanations.
PROMPT;

    try {
        $generatedContent = openrouter_chat($prompt, $model);
    } catch (Exception $e) {
        fwrite(STDERR, "OpenRouter error for $filePath: " . $e->getMessage() . "\n");
        continue;
    }

    $generatedContent = preg_replace('/^```php\s*/', '', $generatedContent);
    $generatedContent = preg_replace('/\s*```\s*$/', '', $generatedContent);
    $generatedContent = trim($generatedContent);

    if (empty($generatedContent) || strlen($generatedContent) < 5) {
        fwrite(STDERR, "Warning: empty result for $filePath, skipping\n");
        continue;
    }

    $files[] = [
        'path'     => $filePath,
        'type'     => 'replace',
        'content'  => base64_encode($generatedContent),
        'sha256'   => hash('sha256', $generatedContent),
    ];
}

if (empty($files)) {
    fwrite(STDERR, "No files generated for $cveId\n");
    exit(1);
}

$remediation_type = !empty($files) ? 'file_replace' : 'file_patch';

$updateResult = sb_update('security_patches', 'cve_id', $cveId, [
    'status'           => 'draft',
    'remediation_type' => $remediation_type,
    'files'            => $files,
]);

if ($updateResult['code'] !== 200 && $updateResult['code'] !== 204) {
    fwrite(STDERR, "Failed to update patch: " . print_r($updateResult, true) . "\n");
    exit(1);
}

fwrite(STDOUT, "Draft updated for $cveId: " . count($files) . " files\n");
exit(0);
