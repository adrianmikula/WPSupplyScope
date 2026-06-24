<?php
require_once __DIR__ . '/lib/env.php';
require_once __DIR__ . '/lib/supabase.php';
require_once __DIR__ . '/lib/openrouter.php';
require_once __DIR__ . '/lib/packagist.php';
require_once __DIR__ . '/lib/semver.php';
require_once __DIR__ . '/lib/diff.php';

$options = getopt('', ['cve::', 'model::', 'force-llm']);
$cveId    = $options['cve'] ?? null;
$model    = $options['model'] ?? 'openai/gpt-4o-mini';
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

$libraryName    = $patch['library_name'];
$libraryVersion = $patch['library_version'];
$patchedVersion = $patch['patched_version'];
$cveDescription = $patch['cve_description'] ?? '';
$sourceVersion  = $libraryVersion ?: $patchedVersion;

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

if (!$forceLlm && $patchedVersion) {
    $statusUpdate = [
        'status'                 => 'draft',
        'upgrade_failed'         => false,
        'upgrade_failure_reason' => null,
        'files'                  => null,
    ];

    $updateResult = sb_update('security_patches', 'cve_id', $cveId, $statusUpdate);

    if ($updateResult['code'] !== 200 && $updateResult['code'] !== 204) {
        fwrite(STDERR, "Failed to update patch: " . print_r($updateResult, true) . "\n");
        exit(1);
    }

    fwrite(STDOUT, "Draft updated for $cveId: upgrade-capable (patched_version=$patchedVersion)\n");
    exit(0);
}

if ($forceLlm && $patchedVersion) {
    sb_update('security_patches', 'cve_id', $cveId, [
        'status'                 => 'draft',
        'upgrade_failed'         => true,
        'upgrade_failure_reason' => 'compatibility_issues',
    ]);
}

if (!$sourceVersion) {
    fwrite(STDERR, "No patched_version and no library_version for $cveId; cannot generate patch\n");
    exit(1);
}

$tmpDir = sys_get_temp_dir() . '/wpids_create_diff_' . preg_replace('/[^a-z0-9_-]/i', '_', $cveId) . '_' . uniqid();

try {
    $vulnExtractDir = fetch_packagist_dist_tarball($vendor, $package, $sourceVersion, $tmpDir . '/vuln');
} catch (Exception $e) {
    fwrite(STDERR, "Packagist tarball error for $libraryName@$sourceVersion: " . $e->getMessage() . "\n");
    fwrite(STDERR, "Unsupported source: cannot generate patch without accessible tarball\n");
    sb_update('security_patches', 'cve_id', $cveId, [
        'status'            => 'draft',
        'upgrade_failed'    => true,
        'upgrade_failure_reason' => 'unsupported_source',
    ]);
    exit(1);
}

$vulnPhpFiles = packagist_php_files($vulnExtractDir);

if (empty($vulnPhpFiles)) {
    fwrite(STDERR, "No PHP files found in tarball for $cveId\n");
    wpids_cleanup_dir($tmpDir);
    exit(1);
}

$patchedExtractDir = null;
$patchedPhpFiles   = [];

if ($patchedVersion) {
    try {
        $patchedExtractDir = fetch_packagist_dist_tarball($vendor, $package, $patchedVersion, $tmpDir . '/patched');
        $patchedPhpFiles  = packagist_php_files($patchedExtractDir);
    } catch (Exception $e) {
        fwrite(STDERR, "Warning: Could not fetch patched tarball ($patchedVersion): "
            . $e->getMessage() . "\n");
        fwrite(STDERR, "Falling back to scratch generation\n");
    }
}

$patchedPhpMap = [];
foreach ($patchedPhpFiles as $pf) {
    $patchedPhpMap[$pf['path']] = $pf['content'];
}

$files = [];
$maxDiffLineRatio = 0.30;

foreach ($vulnPhpFiles as $phpFile) {
    $filePath     = $phpFile['path'];
    $fileContent  = $phpFile['content'];

    if (empty($fileContent) || strlen($fileContent) < 10) {
        continue;
    }

    $sourceLineCount = count(explode("\n", $fileContent));

    $generatedContent = null;
    $isFallback       = false;

    if (!empty($patchedPhpMap[$filePath])) {
        $fullDiff = wpids_diff_from_strings($fileContent, $patchedPhpMap[$filePath], $filePath);

        $lineRatio = wpids_diff_line_ratio($fullDiff, $sourceLineCount);

        if ($lineRatio <= $maxDiffLineRatio) {
            $generatedContent = $fullDiff;
        } else {
            fwrite(STDERR, "Full diff for $filePath is " . ($lineRatio * 100)
                . "% of source — running security-only extraction via LLM\n");
        }

        $prompt = <<<PROMPT
You are a security patch diff generator. Your output is deployed to production WordPress sites. Minimality is more important than completeness.

Library: $libraryName
Version: $sourceVersion
CVE: $cveId

CVE Description: $cveDescription

Here is the full unified diff between the vulnerable file and the fixed file for `$filePath`:

--- BEGIN FULL DIFF ---
$fullDiff
--- END FULL DIFF ---

Here is the VULNERABLE source code again for reference:

--- BEGIN VULNERABLE FILE ---
$fileContent
--- END VULNERABLE FILE ---

Identify only the hunks that are security-relevant for $cveId. Strip any changes related to:
code formatting, comments, docblocks, variable renaming, refactoring, or non-security-related features.

Return ONLY a valid unified diff. No commentary, no markdown, no explanation.
PROMPT;

        try {
            $securityDiff = openrouter_chat($prompt, $model);
            $securityDiff = wpids_normalize_diff_output($securityDiff, $filePath);

            if (!empty($securityDiff)) {
                $secLineCount = count(explode("\n", $securityDiff));
                $secRatio     = $secLineCount / max($sourceLineCount, 1);
                if ($secRatio <= $maxDiffLineRatio * 2) {
                    $generatedContent = $securityDiff;
                } else {
                    fwrite(STDERR, "Security-only diff for $filePath is " . ($secRatio * 100)
                        . "% of source — still over threshold\n");
                    $generatedContent = null;
                }
            }
        } catch (Exception $e) {
            fwrite(STDERR, "LLM security-only extraction failed for $filePath: " . $e->getMessage() . "\n");
        }
    }

    if ($generatedContent === null) {
        $isFallback = true;
        $prompt = <<<PROMPT
You are a security patch diff generator. Your output is deployed to production WordPress sites. Minimality is more important than completeness.

Library: $libraryName
Source Version: $sourceVersion
CVE: $cveId

CVE Description: $cveDescription

Here is file `$filePath` from $libraryName version $sourceVersion, known to be vulnerable to $cveId:

--- BEGIN VULNERABLE FILE ---
$fileContent
--- END VULNERABLE FILE ---

Generate a minimal unified diff that closes this vulnerability. Output ONLY a valid unified diff. No commentary, no markdown, no explanation.

The diff should follow `diff -u` format with lines starting with `---`, `+++`, `@@`, and `+`/`-`/` ` prefixed lines.
PROMPT;

        try {
            $generatedContent = openrouter_chat($prompt, $model);
            $generatedContent = wpids_normalize_diff_output($generatedContent, $filePath);
        } catch (Exception $e) {
            fwrite(STDERR, "OpenRouter error for $filePath (fallback): " . $e->getMessage() . "\n");
            continue;
        }
    }

    $generatedContent = trim($generatedContent);

    if (empty($generatedContent) || strlen($generatedContent) < 20) {
        fwrite(STDERR, "Warning: empty or trivial result for $filePath, skipping\n");
        continue;
    }

    $contentHash = hash('sha256', $generatedContent);
    $expectedHash = hash('sha256', $fileContent); // stored for verification against original

    $files[] = [
        'path'            => $filePath,
        'type'            => 'patch',
        'diff'            => $generatedContent,
        'source_version'  => $sourceVersion,
        'expected_hash'   => $contentHash,
    ];

    $label = $isFallback ? 'fallback' : 'security-extracted';
    fwrite(STDOUT, "  [$label] $filePath (" . strlen($generatedContent) . " bytes)\n");
}

if (empty($files)) {
    fwrite(STDERR, "No diffs generated for $cveId\n");
    wpids_cleanup_dir($tmpDir);
    exit(1);
}

$updateData = [
    'status'         => 'draft',
    'files'          => $files,
];

if (empty($patch['patched_version'])) {
    $updateData['upgrade_failed']         = true;
    $updateData['upgrade_failure_reason'] = 'no_patched_version';
}

$updateResult = sb_update('security_patches', 'cve_id', $cveId, $updateData);

if ($updateResult['code'] !== 200 && $updateResult['code'] !== 204) {
    fwrite(STDERR, "Failed to update patch: " . print_r($updateResult, true) . "\n");
    wpids_cleanup_dir($tmpDir);
    exit(1);
}

fwrite(STDOUT, "Draft updated for $cveId: " . count($files) . " diff files\n");
wpids_cleanup_dir($tmpDir);
exit(0);

function wpids_normalize_diff_output(string $content, string $filePath): string
{
    $content = preg_replace('/^```diff\s*/', '', $content);
    $content = preg_replace('/^```patch\s*/', '', $content);
    $content = preg_replace('/\s*```\s*$/m', '', $content);
    $content = trim($content);

    if (strpos($content, "--- ") === false && strpos($content, "+++ ") === false) {
        $lines = explode("\n", $content);
        $prefixLines = [];
        foreach ($lines as $line) {
            if (preg_match('/^[ +\-@]/', $line)) {
                $prefixLines[] = $line;
            }
        }
        if (!empty($prefixLines)) {
            $reconstructed  = "--- $filePath (vulnerable)\n";
            $reconstructed .= "+++ $filePath (patched)\n";
            $reconstructed .= implode("\n", $prefixLines);
            return $reconstructed;
        }
    }

    return $content;
}
