<?php

function extract_patched_version(string $affectedVersions): string
{
    if (preg_match('/<\s*([\d\.]+)/', $affectedVersions, $matches)) {
        return $matches[1];
    }
    if (preg_match('/fixed\s+([\d\.]+)/i', $affectedVersions, $matches)) {
        return $matches[1];
    }
    return '';
}

function extract_patched_version_from_osv(array $osvVuln): string
{
    foreach ($osvVuln['affected'] ?? [] as $affected) {
        foreach ($affected['ranges'] ?? [] as $range) {
            if ($range['type'] === 'SEMVER') {
                foreach ($range['events'] ?? [] as $event) {
                    if (isset($event['fixed'])) {
                        return $event['fixed'];
                    }
                }
            }
        }
    }
    return '';
}

function semver_matches(string $installed, string $constraint): bool
{
    if (empty($constraint) || $constraint === '*') {
        return true;
    }

    $normalizedInstalled = preg_replace('/^v/', '', $installed);

    if (preg_match('/^[><=!]+\s*[\d\.xX\*]+$/', $constraint)) {
        $op = preg_replace('/[^><=!]+/', '', $constraint);
        $version = trim(preg_replace('/[><=!]+/', '', $constraint));
        $result = version_compare($normalizedInstalled, $version, $op);
        return $result === null ? false : $result;
    }

    if (strpos($constraint, ',') !== false) {
        $parts = array_map('trim', explode(',', $constraint));
        foreach ($parts as $part) {
            if (!semver_matches($normalizedInstalled, $part)) {
                return false;
            }
        }
        return true;
    }

    return preg_match('/^[xX\*]$/', $constraint) === 1;
}
