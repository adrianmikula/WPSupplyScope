<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class FileHashTest extends PHPUnit\Framework\TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Monkey\setUp();
    }

    protected function tearDown(): void
    {
        Monkey\tearDown();
        parent::tearDown();
    }

    public function test_content_sha256_returns_expected_hash()
    {
        $result = cmss_content_sha256('hello');
        $this->assertSame(hash('sha256', 'hello'), $result);
    }

    public function test_content_sha256_is_deterministic()
    {
        $this->assertSame(
            cmss_content_sha256('same content'),
            cmss_content_sha256('same content')
        );
    }

    public function test_content_sha256_differs_for_different_inputs()
    {
        $this->assertNotEquals(
            cmss_content_sha256('content a'),
            cmss_content_sha256('content b')
        );
    }

    public function test_content_sha256_handles_empty_string()
    {
        $result = cmss_content_sha256('');
        $this->assertSame(hash('sha256', ''), $result);
    }

    public function test_file_sha256_returns_false_for_nonexistent_path()
    {
        $this->assertFalse(cmss_file_sha256('/nonexistent/path/file.txt'));
    }

    public function test_file_sha256_returns_hash_for_existing_file()
    {
        $path = WP_PLUGIN_DIR . '/test-plugin/f.txt';
        $expected = hash_file('sha256', $path);
        $this->assertSame($expected, cmss_file_sha256($path));
    }

    public function test_file_sha256_returns_false_for_directory()
    {
        $this->assertFalse(cmss_file_sha256(WP_PLUGIN_DIR));
    }
}
