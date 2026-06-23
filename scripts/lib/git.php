<?php

function get_default_branch(string $repoUrl): ?string
{
    if (!preg_match('#^https?://github\.com/([^/]+/[^/]+)$#', $repoUrl, $matches)) {
        return null;
    }

    $response = fetch_url('https://api.github.com/repos/' . $matches[1], [
        'User-Agent: wp-insecure-dependency-scanner/1.0'
    ]);

    if ($response === null) {
        return null;
    }

    $data = json_decode($response, true);
    return $data['default_branch'] ?? null;
}

function git_clone(string $repoUrl, string $targetDir): void
{
    if (!is_dir($targetDir)) {
        mkdir($targetDir, 0755, true);
    }

    $defaultBranch = get_default_branch($repoUrl) ?: 'main';
    $zip = fetch_url($repoUrl . '/archive/refs/heads/' . $defaultBranch . '.zip');

    if ($zip === null) {
        throw new RuntimeException('Failed to fetch repo archive for branch: ' . $defaultBranch);
    }

    $zipFile = $targetDir . '/repo.zip';
    file_put_contents($zipFile, $zip);

    $command = 'unzip -q ' . escapeshellarg($zipFile) . ' -d ' . escapeshellarg($targetDir);
    exec($command, $output, $returnVar);

    if ($returnVar !== 0) {
        throw new RuntimeException('Failed to extract archive');
    }

    unlink($zipFile);

    $entries = scandir($targetDir);
    foreach ($entries as $entry) {
        if ($entry === '.' || $entry === '..' || $entry === 'repo.zip') {
            continue;
        }
        $innerDir = $targetDir . '/' . $entry;
        if (is_dir($innerDir)) {
            $files = scandir($innerDir);
            if (count($files) > 2) {
                rename($innerDir, $targetDir . '_tmp');
                rmdir($innerDir);
                rename($targetDir . '_tmp', $targetDir);
                break;
            }
        }
    }
}

function git_get_fix_commit(string $repoUrl, string $versionTag): ?string
{
    if (!preg_match('#^https?://github\.com/([^/]+/[^/]+)$#', $repoUrl, $matches)) {
        return null;
    }

    $response = fetch_url('https://api.github.com/repos/' . $matches[1] . '/commits?sha=' . urlencode($versionTag) . '&per_page=1', [
        'User-Agent: wp-insecure-dependency-scanner/1.0'
    ]);

    if ($response === null) {
        return null;
    }

    $data = json_decode($response, true);
    return $data[0]['sha'] ?? null;
}

function git_diff_files(string $repoUrl, string $commitSha): array
{
    if (!preg_match('#^https?://github\.com/([^/]+/[^/]+)$#', $repoUrl, $matches)) {
        return [];
    }

    $response = fetch_url(
        'https://api.github.com/repos/' . $matches[1] . '/commits/' . $commitSha,
        ['User-Agent: wp-insecure-dependency-scanner/1.0']
    );

    if ($response === null) {
        return [];
    }

    $data = json_decode($response, true);
    $files = [];
    foreach ($data['files'] ?? [] as $file) {
        $path = $file['filename'] ?? '';
        if (substr($path, -4) === '.php') {
            $files[] = $path;
        }
    }
    return $files;
}

function git_get_file_content(string $repoUrl, string $commitSha, string $filePath): string
{
    if (!preg_match('#^https?://github\.com/([^/]+/[^/]+)$#', $repoUrl, $matches)) {
        return '';
    }

    $encodedPath = rawurlencode(ltrim($filePath, '/'));
    $response = fetch_url(
        'https://api.github.com/repos/' . $matches[1] . '/contents/' . $encodedPath . '?ref=' . $commitSha,
        ['User-Agent: wp-insecure-dependency-scanner/1.0']
    );

    if ($response === null) {
        return '';
    }

    $data = json_decode($response, true);
    if (!is_array($data) || empty($data['content'])) {
        return '';
    }

    return base64_decode($data['content']);
}

function fetch_url(string $url, array $extraHeaders = []): ?string
{
    $headers = array_merge([
        'Accept: application/json',
    ], $extraHeaders);

    $context = stream_context_create([
        'http' => [
            'method' => 'GET',
            'header' => implode("\r\n", $headers) . "\r\n",
            'timeout' => 30,
            'ignore_errors' => true,
        ]
    ]);

    $response = @file_get_contents($url, false, $context);

    $statusLine = $http_response_header[0] ?? 'HTTP/1.1 000';
    preg_match('#HTTP/\d+\.\d+\s+(\d+)#', $statusLine, $matches);
    $code = (int)($matches[1] ?? 0);

    if ($code >= 400 || $response === false) {
        return null;
    }

    return $response;
}
