<?php

class SecurityFixVerificationTest extends PHPUnit\Framework\TestCase
{
    public function test_build_script_handles_missing_env_file_gracefully()
    {
        $source = $this->readPath('scripts/build.sh');

        $this->assertStringContainsString('if [ ! -f "$ROOT_DIR/.env" ]; then', $source);
        $this->assertStringContainsString('SKIPPED (no .env file', $source);
        $this->assertStringContainsString('if [ -z "$WPIDS_PREMIUM_API_URL" ]; then', $source);
        $this->assertStringContainsString('WPIDS_PREMIUM_API_URL must be set in .env for premium build', $source);
        $this->assertStringContainsString('ERROR: Premium build aborted.', $source);
    }

    public function test_distignore_excludes_config_php_from_releases()
    {
        $source = $this->readPath('.distignore');

        $this->assertMatchesRegularExpression('/(^|\n)\s*config\.php\s*($|\n)/', $source);
    }

    public function test_existing_premium_zip_does_not_contain_config_php()
    {
        $zip = dirname(__DIR__) . '/build/wp-insecure-dependency-scanner-premium.zip';
        if (!is_file($zip)) {
            $this->markTestSkipped('Premium ZIP has not been built yet.');
        }

        if (!self::canListZip($zip)) {
            $this->markTestSkipped('unzip command is unavailable.');
        }

        exec('unzip -l ' . escapeshellarg($zip), $output, $status);

        $this->assertSame(0, $status);
        $this->assertStringNotContainsString('config.php', implode("\n", $output));
    }

    private function readPath($relative_path)
    {
        return file_get_contents(dirname(__DIR__) . '/' . $relative_path);
    }

    private static function canListZip($zip)
    {
        exec('command -v unzip >/dev/null 2>&1', $output, $status);

        return $status === 0;
    }
}
