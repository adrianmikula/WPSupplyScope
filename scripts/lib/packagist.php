<?php

function packagist_security_advisories(string $packages = null): array
{
    $url = 'https://packagist.org/api/security-advisories/';
    $query = http_build_query(array_filter(['packages' => $packages ? explode(',', $packages) : null]));
    $fullUrl = $url . ($query ? '?' . $query : '');

    $context = stream_context_create([
        'http' => [
            'method' => 'GET',
            'header' => "Accept: application/json\r\n",
            'timeout' => 30,
            'ignore_errors' => true,
        ]
    ]);

    $response = @file_get_contents($fullUrl, false, $context);

    $statusLine = $http_response_header[0] ?? 'HTTP/1.1 000';
    preg_match('#HTTP/\d+\.\d+\s+(\d+)#', $statusLine, $matches);
    $code = (int)($matches[1] ?? 0);

    if ($code !== 200 || $response === false) {
        throw new RuntimeException('Packagist API error: HTTP ' . $code);
    }

    $data = json_decode($response, true);
    return $data['advisories'] ?? [];
}

function fetch_packagist_package_info(string $vendor, string $package): array
{
    $name = $vendor . '/' . $package;
    $url = 'https://packagist.org/packages/' . rawurlencode($name) . '.json';

    $context = stream_context_create([
        'http' => [
            'method' => 'GET',
            'header' => "Accept: application/json\r\n",
            'timeout' => 30,
            'ignore_errors' => true,
        ]
    ]);

    $response = @file_get_contents($url, false, $context);

    $statusLine = $http_response_header[0] ?? 'HTTP/1.1 000';
    preg_match('#HTTP/\d+\.\d+\s+(\d+)#', $statusLine, $matches);
    $code = (int)($matches[1] ?? 0);

    if ($code !== 200 || $response === false) {
        throw new RuntimeException('Packagist API error for ' . $name . ': HTTP ' . $code);
    }

    $data = json_decode($response, true);
    return $data['package'] ?? [];
}

function fetch_packagist_dist_tarball(string $vendor, string $package, string $version, string $targetDir): string
{
    if (!is_dir($targetDir) && !mkdir($targetDir, 0755, true) && !is_dir($targetDir)) {
        throw new RuntimeException('Failed to create target directory: ' . $targetDir);
    }

    $packageInfo = fetch_packagist_package_info($vendor, $package);

    if (empty($packageInfo['versions']) || !is_array($packageInfo['versions'])) {
        throw new RuntimeException('No versions found for ' . $vendor . '/' . $package);
    }

    $versionEntry = null;

    foreach ($packageInfo['versions'] as $ver) {
        if (isset($ver['version']) && $ver['version'] === $version) {
            $versionEntry = $ver;
            break;
        }
    }

    if ($versionEntry === null) {
        $versionEntry = $packageInfo['versions'][0] ?? null;
    }

    if ($versionEntry === null || empty($versionEntry['dist']['url'])) {
        throw new RuntimeException('No dist tarball URL found for ' . $vendor . '/' . $package . ' version ' . $version);
    }

    $distUrl = $versionEntry['dist']['url'];
    $tmpFile = sys_get_temp_dir() . '/wpids_tarball_' . uniqid() . '.tar.gz';

    $downloaded = @file_put_contents($tmpFile, file_get_contents($distUrl));
    if ($downloaded === false || $downloaded === 0) {
        @unlink($tmpFile);
        throw new RuntimeException('Failed to download tarball from ' . $distUrl);
    }

    $phar = new PharData($tmpFile);
    $extractDir = $targetDir . '/extracted';

    if (!is_dir($extractDir)) {
        mkdir($extractDir, 0755, true);
    }

    try {
        $phar->extractTo($extractDir, null, true);
    } catch (Exception $e) {
        @unlink($tmpFile);
        throw new RuntimeException('Failed to extract tarball: ' . $e->getMessage());
    }

    @unlink($tmpFile);

    $entries = scandir($extractDir);
    if ($entries === false) {
        throw new RuntimeException('Failed to read extracted directory');
    }

    $innerDir = null;
    foreach ($entries as $entry) {
        if ($entry !== '.' && $entry !== '..' && is_dir($extractDir . '/' . $entry)) {
            $innerDir = $entry;
            break;
        }
    }

    if ($innerDir === null) {
        throw new RuntimeException('Unexpected tarball structure: no top-level directory found in ' . $extractDir);
    }

    return $extractDir . '/' . $innerDir;
}

function packagist_php_files(string $extractDir): array
{
    $files = [];
    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($extractDir, RecursiveDirectoryIterator::SKIP_DOTS)
    );

    foreach ($iterator as $file) {
        if ($file->isFile() && strtolower($file->getExtension()) === 'php') {
            $relativePath = substr($file->getPathname(), strlen($extractDir) + 1);
            $files[] = [
                'path' => $relativePath,
                'full_path' => $file->getPathname(),
                'content' => file_get_contents($file->getPathname()),
            ];
        }
    }

    return $files;
}
