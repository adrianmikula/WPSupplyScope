<?php
require_once __DIR__ . '/lib/env.php';
require_once __DIR__ . '/lib/supabase.php';
require_once __DIR__ . '/lib/packagist.php';
require_once __DIR__ . '/lib/osvdev.php';
require_once __DIR__ . '/lib/semver.php';

$pluginsFile = __DIR__ . '/plugins.json';
if (!file_exists($pluginsFile)) {
    fwrite(STDERR, "plugins.json not found\n");
    exit(1);
}

$pluginsData = json_decode(file_get_contents($pluginsFile), true);
if (!is_array($pluginsData)) {
    fwrite(STDERR, "Invalid plugins.json\n");
    exit(1);
}

$knownPackages = [];
foreach ($pluginsData as $pluginName => $packages) {
    foreach ($packages as $pkg) {
        $pkg = trim($pkg);
        if ($pkg === '') continue;
        $knownPackages[$pkg] = true;
    }
}
$knownPackages = array_keys($knownPackages);
sort($knownPackages);

$advisories = [];
try {
    $advisories = packagist_security_advisories(implode(',', $knownPackages));
} catch (Exception $e) {
    fwrite(STDERR, "Packagist API error: " . $e->getMessage() . "\n");
}

$combinedCves = [];
foreach ($knownPackages as $packageName) {
    $pkgAdvs = $advisories[$packageName] ?? [];
    foreach ($pkgAdvs as $adv) {
        $cveId = $adv['cve'] ?? null;
        if (!$cveId) continue;

        $existing = sb_query('security_patches', 'cve_id=eq.' . urlencode($cveId) . '&select=patch_id,status');
        if ($existing['code'] === 200 && !empty($existing['body'])) {
            $status = $existing['body'][0]['status'] ?? '';
            if ($status === 'published' || $status === 'withdrawn') {
                continue;
            }
        }

        $affectedVersions = $adv['affectedVersions'] ?? '';
        $patchedVersion = '';
        if ($affectedVersions) {
            $patchedVersion = extract_patched_version($affectedVersions);
        }

        $combinedCves[$cveId] = [
            'patch_id'            => $packageName . '-' . $cveId,
            'cve_id'              => $cveId,
            'library_name'        => $packageName,
            'library_version'     => $affectedVersions,
            'patched_version'     => $patchedVersion,
            'affected_versions'   => $affectedVersions,
            'severity'            => strtolower($adv['severity'] ?? 'medium'),
            'status'              => 'draft',
            'cve_source'          => 'packagist',
            'source_url'          => $adv['url'] ?? '',
            'cve_description'     => $adv['title'] ?? $adv['description'] ?? '',
            'files'               => null,
        ];
    }
}

try {
    $osvVulns = osvdev_query_packagist(implode(',', $knownPackages));
} catch (Exception $e) {
    $osvVulns = [];
}

foreach ($osvVulns as $vuln) {
    $aliases = $vuln['aliases'] ?? [];
    foreach ($aliases as $cveId) {
        if (isset($combinedCves[$cveId])) {
            $osvPatched = extract_patched_version_from_osv($vuln);
            if ($osvPatched) {
                $combinedCves[$cveId]['patched_version'] = $osvPatched;
            }
            $combinedCves[$cveId]['cve_source'] = 'osv';
            if (!empty($vuln['details'])) {
                $combinedCves[$cveId]['cve_description'] = $vuln['details'];
            }
        }
    }
}

$created = 0;
$skipped = 0;
foreach ($combinedCves as $cveId => $row) {
    $result = sb_insert('security_patches', $row);
    if ($result['code'] === 201) {
        $created++;
    } else {
        $skipped++;
    }
}

fwrite(STDOUT, "Ingestion complete: $created new drafts, $skipped skipped\n");
exit(0);
