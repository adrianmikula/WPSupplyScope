<?php

function wpids_fetch_wordpress_org_source(string $pluginSlug, string $version = 'trunk'): string
{
    $sanitized = preg_replace('/[^a-z0-9_-]/i', '_', $pluginSlug);
    $tmpDir = sys_get_temp_dir() . '/wpids_source_' . $sanitized . '_' . uniqid();

    if (!mkdir($tmpDir, 0755, true) && !is_dir($tmpDir)) {
        throw new RuntimeException('Failed to create source directory: ' . $tmpDir);
    }

    if ($version === 'trunk') {
        $checkoutDir = $tmpDir . '/' . $sanitized;
        if (!mkdir($checkoutDir, 0755, true) && !is_dir($checkoutDir)) {
            wpids_cleanup_dir($tmpDir);
            throw new RuntimeException('Failed to create checkout directory');
        }

        $cmd = 'svn checkout --depth empty https://plugins.svn.wordpress.org/'
            . escapeshellarg($pluginSlug) . '/ ' . escapeshellarg($checkoutDir)
            . ' 2>&1';

        exec($cmd, $outputLines, $exitCode);
        if ($exitCode !== 0) {
            wpids_cleanup_dir($tmpDir);
            throw new RuntimeException('SVN checkout failed: ' . implode("\n", $outputLines));
        }

        $cmd = 'svn update --set-depth infinity ' . escapeshellarg($checkoutDir . '/trunk')
            . ' 2>&1';

        exec($cmd, $outputLines, $exitCode);
        if ($exitCode !== 0) {
            wpids_cleanup_dir($tmpDir);
            throw new RuntimeException('SVN update failed: ' . implode("\n", $outputLines));
        }

        $sourceDir = $checkoutDir . '/trunk';
    } else {
        $tagsUrl = 'https://plugins.svn.wordpress.org/' . $pluginSlug . '/tags/' . $version;
        $targetDir = $tmpDir . '/' . $sanitized . '_' . $version;

        $cmd = 'svn checkout ' . escapeshellarg($tagsUrl) . ' ' . escapeshellarg($targetDir)
            . ' 2>&1';

        exec($cmd, $outputLines, $exitCode);
        if ($exitCode !== 0) {
            wpids_cleanup_dir($tmpDir);
            throw new RuntimeException('SVN checkout of tag failed: ' . implode("\n", $outputLines));
        }

        $sourceDir = $targetDir;
    }

    if (!is_dir($sourceDir) || !count(scandir($sourceDir)) > 2) {
        wpids_cleanup_dir($tmpDir);
        throw new RuntimeException('SVN checkout produced empty directory for ' . $pluginSlug . ' @ ' . $version);
    }

    return $sourceDir;
}

function wpids_fetch_packagist_source(string $vendor, string $package, string $version): string
{
    $tmpDir = sys_get_temp_dir() . '/wpids_packagist_' . $vendor . '_' . $package . '_' . uniqid();

    if (!mkdir($tmpDir, 0755, true) && !is_dir($tmpDir)) {
        throw new RuntimeException('Failed to create temp directory');
    }

    $extractDir = fetch_packagist_dist_tarball($vendor, $package, $version, $tmpDir);

    $innerDir = null;
    $entries = scandir($extractDir);
    if ($entries !== false) {
        foreach ($entries as $entry) {
            if ($entry !== '.' && $entry !== '..' && is_dir($extractDir . '/' . $entry)) {
                $innerDir = $entry;
                break;
            }
        }
    }

    if ($innerDir === null) {
        wpids_cleanup_dir($tmpDir);
        throw new RuntimeException('Unexpected tarball structure: no top-level directory in ' . $extractDir);
    }

    return $extractDir . '/' . $innerDir;
}

function wpids_fetch_plugin_source(string $pluginSlug, string $version = 'trunk', string $type = 'auto'): string
{
    if ($type === 'packagist' || ($type === 'auto' && strpos($pluginSlug, '/') !== false)) {
        [$vendor, $package] = explode('/', $pluginSlug, 2);
        return wpids_fetch_packagist_source($vendor, $package, $version);
    }

    if ($type === 'wordpress.org' || $type === 'auto') {
        return wpids_fetch_wordpress_org_source($pluginSlug, $version);
    }

    throw new InvalidArgumentException('Unsupported source type: ' . $type);
}

function wpids_cleanup_dir(string $dir): void
{
    if (!is_dir($dir)) {
        return;
    }

    $items = scandir($dir);
    if ($items === false) {
        return;
    }

    foreach ($items as $item) {
        if ($item === '.' || $item === '..') {
            continue;
        }

        $path = $dir . '/' . $item;
        if (is_dir($path)) {
            wpids_cleanup_dir($path);
        } else {
            @unlink($path);
        }
    }

    @rmdir($dir);
}
