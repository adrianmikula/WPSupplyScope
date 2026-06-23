<?php

function git_clone(string $repoUrl, string $targetDir): void
{
    if (!is_dir($targetDir)) {
        mkdir($targetDir, 0755, true);
    }

    $zip = fetch_url($repoUrl . '/archive/refs/heads/main.zip');
    if ($zip === null) {
        $zip = fetch_url($repoUrl . '/archive/refs/heads/master.zip');
    }

    if ($zip === null) {
        throw new RuntimeException('Failed to fetch repo archive');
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

function git_get_fix_commit(string $repoDir, string $versionTag): ?string
{
    $repo = parse_repo_owner_and_name($repoDir);
    if (!$repo) {
        return null;
    }

    $url = 'https://api.github.com/repos/' . $repo . '/commits?sha=' . urlencode($versionTag) . '&per_page=1';
    $response = fetch_url($url, [
        'User-Agent: wp-insecure-dependency-scanner/1.0'
    ]);

    if ($response === null) {
        return null;
    }

    $data = json_decode($response, true);
    return $data[0]['sha'] ?? null;
}

function git_diff_files(string $repoDir, string $commitSha): array
{
    $command = 'cd ' . escapeshellarg($repoDir) . ' && git diff --name-only ' . escapeshellarg($commitSha . '^..' . $commitSha) . " -- '*.php'";
    exec($command, $output, $returnVar);
    if ($returnVar !== 0) {
        return [];
    }
    return array_filter($output);
}

function git_get_file_content(string $repoDir, string $commitSha, string $filePath): string
{
    $command = 'cd ' . escapeshellarg($repoDir) . ' && git show ' . escapeshellarg($commitSha . ':' . $filePath);
    exec($command, $output, $returnVar);
    return implode("\n", $output);
}

function parse_repo_owner_and_name(string $repoDir): ?string
{
    $remoteCommand = 'cd ' . escapeshellarg($repoDir) . ' && git config --get remote.origin.url';
    exec($remoteCommand, $output, $returnVar);
    if (empty($output)) {
        return null;
    }

    $url = $output[0];
    $url = preg_replace('#\.git$#', '', $url);
    $url = str_replace(['git@github.com:', 'https://github.com/'], '', $url);

    return $url;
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
