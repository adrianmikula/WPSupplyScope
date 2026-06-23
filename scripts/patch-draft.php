<?php
require_once __DIR__ . '/lib/env.php';
require_once __DIR__ . '/lib/supabase.php';
require_once __DIR__ . '/lib/openrouter.php';
require_once __DIR__ . '/lib/git.php';
require_once __DIR__ . '/lib/semver.php';

$options = getopt('', ['cve::', 'model::']);
$cveId = $options['cve'] ?? null;
$model = $options['model'] ?? 'openai/gpt-4o-mini';

if (!$cveId) {
    fwrite(STDERR, "Missing required --cve argument\n");
    exit(1);
}

$result = sb_query('patches', 'cve_id=eq.' . urlencode($cveId) . '&select=*');
if ($result['code'] !== 200 || empty($result['body'])) {
    fwrite(STDERR, "Draft not found for CVE: $cveId\n");
    exit(1);
}

$patch = $result['body'][0];
if ($patch['status'] !== 'draft') {
    fwrite(STDERR, "Patch $cveId is not in draft status\n");
    exit(1);
}

$libraryName = $patch['library_name'];
$libraryVersion = $patch['library_version'];
$patchedVersion = $patch['patched_version'];

$repoDir = '/tmp/' . preg_replace('/[^a-z0-9_-]/i', '_', $libraryName);
$repoUrl = 'https://github.com/' . $libraryName . '.git';

try {
    if (!is_dir($repoDir)) {
        git_clone($repoUrl, $repoDir);
    }
} catch (Exception $e) {
    fwrite(STDERR, "Git clone error: " . $e->getMessage() . "\n");
    exit(1);
}

if (!is_dir($repoDir)) {
    fwrite(STDERR, "Repo directory not found\n");
    exit(1);
}

$affectedTag = 'v' . ltrim($libraryVersion, 'v');
$fixCommit = null;

try {
    $fixCommit = git_get_fix_commit($repoDir, $affectedTag);
} catch (Exception $e) {
    fwrite(STDERR, "Git fix commit error: " . $e->getMessage() . "\n");
    exit(1);
}

if (!$fixCommit) {
    fwrite(STDERR, "Could not determine fix commit for $libraryName at $affectedTag\n");
    exit(1);
}

$changedFiles = git_diff_files($repoDir, $fixCommit);
$files = [];

foreach ($changedFiles as $filePath) {
    if (substr($filePath, -4) !== '.php') {
        continue;
    }

    $patchedContent = git_get_file_content($repoDir, $fixCommit, $filePath);
    if (empty($patchedContent)) {
        continue;
    }

    $prompt = <<<PROMPT
You are a security patch author. The following PHP file contains a known vulnerability identified by CVE $cveId.

Library: $libraryName
Version: $libraryVersion
Patched version: $patchedVersion
Fix commit: $fixCommit

Here is the POST-patch (fixed) source code for `$filePath`:

--- BEGIN FIXED FILE ---
$patchedContent
--- END FIXED FILE ---

Return the complete, valid PHP source code for this file. Do NOT add any commentary, markdown, or explanation. Output ONLY the raw PHP file contents.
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

    $files[] = [
        'path' => $filePath,
        'type' => 'replace',
        'content' => base64_encode($generatedContent),
        'sha256' => hash('sha256', $generatedContent),
    ];
}

if (empty($files)) {
    fwrite(STDERR, "No files generated for $cveId\n");
    exit(1);
}

$updateResult = sb_update('patches', 'cve_id', $cveId, [
    'status' => 'draft',
    'files' => $files,
]);

if ($updateResult['code'] !== 200 && $updateResult['code'] !== 204) {
    fwrite(STDERR, "Failed to update patch: " . print_r($updateResult, true) . "\n");
    exit(1);
}

fwrite(STDOUT, "Draft updated for $cveId: " . count($files) . " files\n");
exit(0);
