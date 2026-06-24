<?php

function wpids_generate_unified_diff(array $originalLines, array $patchedLines, string $sourcePath): string
{
    $diffLines = [];
    $diffLines[] = '--- ' . $sourcePath . ' (vulnerable)';
    $diffLines[] = '+++ ' . $sourcePath . ' (patched)';

    $maxLines = max(count($originalLines), count($patchedLines));
    $i = 0;

    while ($i < $maxLines) {
        $orig = $originalLines[$i] ?? null;
        $patch = $patchedLines[$i] ?? null;

        if ($orig === $patch) {
            $i++;
            continue;
        }

        $hunkStartOriginal = $i + 1;
        $hunkStartPatched  = $i + 1;
        $contextBefore     = [];
        $hunkLines         = [];
        $originalCount     = 0;
        $patchedCount      = 0;

        while ($i < $maxLines) {
            $orig      = $originalLines[$i] ?? null;
            $patchLine = $patchedLines[$i] ?? null;

            if ($orig === $patchLine) {
                $contextBefore[] = ' ' . ($orig ?? '');
                if (count($contextBefore) > 3) {
                    array_shift($contextBefore);
                }
                $i++;
                continue;
            }

            $chunkOrig    = $orig ?? '';
            $chunkPatched = $patchLine ?? '';
            $hunkLines[]  = '-' . $chunkOrig;
            $hunkLines[]  = '+' . $chunkPatched;
            $originalCount++;
            $patchedCount++;
            $i++;

            while ($i < $maxLines) {
                $o2 = $originalLines[$i] ?? null;
                $p2 = $patchedLines[$i] ?? null;
                if ($o2 === $p2) {
                    break;
                }
                $hunkLines[] = '-' . ($o2 ?? '');
                $hunkLines[] = '+' . ($p2 ?? '');
                $originalCount++;
                $patchedCount++;
                $i++;
            }
            break;
        }

        $contextBlock = [];
        $j = 0;
        while ($j < count($contextBefore) && $i + $j < $maxLines) {
            $nextOrig = $originalLines[$i + $j] ?? null;
            $nextPatch = $patchedLines[$i + $j] ?? null;
            if ($nextOrig === $nextPatch) {
                $contextBlock[] = ' ' . ($nextOrig ?? '');
                $j++;
            } else {
                break;
            }
        }

        $totalHunkLines = $originalCount + $patchedCount + count($contextBlock);
        $diffLines[]   = '@@ -' . $hunkStartOriginal . ',' . $originalCount
                       . ' +' . $hunkStartPatched . ',' . $patchedCount
                       . ' @@';

        foreach ($contextBefore as $ctx) {
            $diffLines[] = $ctx;
        }
        foreach ($hunkLines as $hl) {
            $diffLines[] = $hl;
        }
        foreach ($contextBlock as $cb) {
            $diffLines[] = $cb;
        }

        $i += $j;
    }

    return implode("\n", $diffLines);
}

function wpids_apply_unified_diff(string $originalContent, string $diffString, string $targetPath): string
{
    $tmpDir = sys_get_temp_dir() . '/wpids_diff_' . uniqid();
    if (!mkdir($tmpDir, 0755, true) && !is_dir($tmpDir)) {
        throw new RuntimeException('Failed to create temp dir: ' . $tmpDir);
    }

    $originalFile  = $tmpDir . '/original';
    $diffFile      = $tmpDir . '/patch.diff';
    $outputFile    = $tmpDir . '/patched';

    file_put_contents($originalFile, $originalContent);
    file_put_contents($diffFile,   $diffString);

    $cmd = escapeshellcmd('patch') . ' -p1 --batch -d '
         . escapeshellarg($tmpDir)
         . ' < ' . escapeshellarg($diffFile)
         . ' > ' . escapeshellarg($outputFile) . ' 2>&1';

    exec($cmd, $outputLines, $exitCode);

    $stderrOutput = file_get_contents($outputFile);
    wpids_cleanup_dir($tmpDir);

    if ($exitCode !== 0) {
        throw new RuntimeException(
            'patch command failed (exit ' . $exitCode . '): ' . ($stderrOutput ?: 'unknown error')
        );
    }

    if (!file_exists($outputFile)) {
        $patchedContent = $originalContent;
    } else {
        $patchedContent = file_get_contents($outputFile);
    }

    if ($patchedContent === false) {
        throw new RuntimeException('Failed to read patched output file');
    }

    return $patchedContent;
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

function wpids_diff_line_ratio(string $diffString, int $sourceLineCount): float
{
    $added   = 0;
    $removed = 0;
    $lines   = explode("\n", $diffString);

    foreach ($lines as $line) {
        if (strlen($line) > 1 && $line[0] === '+' && $line[1] !== '+') {
            $added++;
        } elseif (strlen($line) > 1 && $line[0] === '-' && $line[1] !== '-') {
            $removed++;
        }
    }

    $changed = $added + $removed;

    if ($sourceLineCount === 0) {
        return $changed > 0 ? 1.0 : 0.0;
    }

    return $changed / $sourceLineCount;
}

function wpids_lint_php_file(string $filePath): array
{
    $phpBinary = PHP_BINARY;
    $cmd       = escapeshellcmd($phpBinary) . ' -l ' . escapeshellarg($filePath) . ' 2>&1';
    exec($cmd, $outputLines, $exitCode);

    $output = implode("\n", $outputLines);
    $passed = $exitCode === 0 && stripos($output, 'errors') === false;

    return [
        'passed' => $passed,
        'output' => $output,
        'exit_code' => $exitCode,
    ];
}

function wpids_diff_from_strings(string $original, string $patched, string $sourcePath): string
{
    $origLines = explode("\n", $original);
    $patchLines = explode("\n", $patched);
    return wpids_generate_unified_diff($origLines, $patchLines, $sourcePath);
}
