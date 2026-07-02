<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class RollbackEdgeCasesTest extends PHPUnit\Framework\TestCase
{
    private $option_store = [];

    protected function setUp(): void
    {
        parent::setUp();
        Monkey\setUp();

        $this->option_store = [];

        Functions\when('get_option')->alias(function ($key, $default = false) {
            return $this->option_store[$key] ?? $default;
        });
        Functions\when('update_option')->alias(function ($key, $value) {
            $this->option_store[$key] = $value;
            return true;
        });
        Functions\when('wp_mkdir_p')->alias(function ($path) {
            if (!is_dir($path)) {
                mkdir($path, 0777, true);
            }
            return true;
        });
    }

    protected function tearDown(): void
    {
        Monkey\tearDown();
        parent::tearDown();
    }

    public function test_store_package_archive_saves_and_retrieves()
    {
        if (!class_exists('ZipArchive')) {
            $this->markTestSkipped('ZipArchive not available');
        }

        $tmp_file = sys_get_temp_dir() . '/wpids-test-archive-' . uniqid() . '.zip';
        $zip = new ZipArchive();
        if ($zip->open($tmp_file, ZipArchive::CREATE) === true) {
            $zip->addFromString('test.txt', 'test content');
            $zip->close();
        }

        $restore_dir = sys_get_temp_dir() . '/wpids-test-restore-' . uniqid();

        $rollback = new WPIDS_Rollback();
        $result   = $rollback->store_package_archive('test-plugin', 'vendor/package', $tmp_file);

        $this->assertTrue($result);

        $archive = $rollback->get_package_archive('test-plugin', 'vendor/package');
        $this->assertNotEmpty($archive);

        $restored = $rollback->restore_package_archive('test-plugin', 'vendor/package', $restore_dir);
        $this->assertTrue($restored);

        @unlink($tmp_file);
        $rollback->delete_dir_recursive($restore_dir);
    }

    public function test_store_package_archive_returns_false_on_unreadable_file()
    {
        $rollback = new WPIDS_Rollback();
        $result   = $rollback->store_package_archive('test-plugin', 'vendor/nonexistent', '/nonexistent/file.zip');
        $this->assertFalse($result);
    }

    public function test_get_package_archive_returns_empty_for_nonexistent()
    {
        $rollback = new WPIDS_Rollback();
        $archive  = $rollback->get_package_archive('nonexistent-plugin', 'vendor/package');
        $this->assertEmpty($archive);
    }

    public function test_restore_package_archive_returns_false_when_no_archive_stored()
    {
        $rollback = new WPIDS_Rollback();
        $result   = $rollback->restore_package_archive('nonexistent', 'vendor/package', '/tmp');
        $this->assertFalse($result);
    }

    public function test_purge_package_archives_removes_old_entries()
    {
        $rollback = new WPIDS_Rollback();

        $tmp_file = sys_get_temp_dir() . '/wpids-test-purge-' . uniqid() . '.zip';
        file_put_contents($tmp_file, 'data');
        $rollback->store_package_archive('plugin-a', 'vendor/pkg', $tmp_file);

        $store_key = WPIDS_Rollback::PACKAGE_ARCHIVE_KEY;
        foreach ($this->option_store[$store_key] as $key => &$data) {
            $data['timestamp'] = 1;
        }

        $rollback->purge_package_archives();

        $this->assertEmpty($this->option_store[$store_key]);

        @unlink($tmp_file);
    }

    public function test_purge_package_archives_keeps_recent_entries()
    {
        $rollback = new WPIDS_Rollback();

        $tmp_file = sys_get_temp_dir() . '/wpids-test-keep-' . uniqid() . '.zip';
        file_put_contents($tmp_file, 'data');
        $rollback->store_package_archive('plugin-a', 'vendor/pkg', $tmp_file);

        $rollback->purge_package_archives();

        $store_key = WPIDS_Rollback::PACKAGE_ARCHIVE_KEY;
        $this->assertCount(1, $this->option_store[$store_key]);

        @unlink($tmp_file);
    }

    public function test_delete_dir_recursive_removes_directory()
    {
        $tmp_dir = sys_get_temp_dir() . '/wpids-test-delete-' . uniqid();
        mkdir($tmp_dir . '/sub', 0777, true);
        file_put_contents($tmp_dir . '/file.txt', 'test');
        file_put_contents($tmp_dir . '/sub/file2.txt', 'test2');

        $rollback = new WPIDS_Rollback();
        $rollback->delete_dir_recursive($tmp_dir);

        $this->assertFileDoesNotExist($tmp_dir);
    }

    public function test_restore_creates_missing_target_directory()
    {
        $rollback = new WPIDS_Rollback();
        $rollback->store_pre_patch('plugin-new', 'new-dir/file.txt', 'patch-1', 'content');

        $restored = $rollback->restore('plugin-new', 'new-dir/file.txt', 'patch-1');
        $this->assertTrue($restored);

        $expected = WP_PLUGIN_DIR . '/plugin-new/new-dir/file.txt';
        $this->assertEquals('content', file_get_contents($expected));

        @unlink($expected);
        @rmdir(dirname($expected));
        @rmdir(WP_PLUGIN_DIR . '/plugin-new');
    }

    public function test_store_pre_patch_with_non_array_store()
    {
        $this->option_store[WPIDS_Rollback::STORE_KEY] = 'invalid';

        $rollback = new WPIDS_Rollback();
        $key      = $rollback->store_pre_patch('plugin-a', 'file.php', 'patch-1', 'content');

        $this->assertNotEmpty($key);
        $store = $this->option_store[WPIDS_Rollback::STORE_KEY];
        $this->assertIsArray($store);
    }

    public function test_purge_expired_with_non_array_store()
    {
        $this->option_store[WPIDS_Rollback::STORE_KEY] = 'invalid';

        $rollback = new WPIDS_Rollback();
        $rollback->purge_expired();

        $this->assertSame('invalid', $this->option_store[WPIDS_Rollback::STORE_KEY]);
    }

    public function test_purge_package_archives_with_non_array_store()
    {
        $this->option_store[WPIDS_Rollback::PACKAGE_ARCHIVE_KEY] = 'invalid';

        $rollback = new WPIDS_Rollback();
        $rollback->purge_package_archives();

        $this->assertSame('invalid', $this->option_store[WPIDS_Rollback::PACKAGE_ARCHIVE_KEY]);
    }
}
