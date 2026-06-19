<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class RollbackTest extends PHPUnit\Framework\TestCase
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
            if ( ! is_dir( $path ) ) {
                mkdir( $path, 0777, true );
            }
            return true;
        });
    }

    protected function tearDown(): void
    {
        Monkey\tearDown();
        parent::tearDown();
    }

    public function test_store_pre_patch_saves_content()
    {
        $rollback = new WPIDS_Rollback();
        $key = $rollback->store_pre_patch(
            'sample-plugin',
            'vendor/guzzlehttp/guzzle/src/Client.php',
            'patch-123',
            'original content'
        );

        $this->assertEquals('sample-plugin:vendor/guzzlehttp/guzzle/src/Client.php:patch-123', $key);

        $data = $this->option_store[WPIDS_Rollback::STORE_KEY];
        $this->assertArrayHasKey($key, $data);
        $this->assertEquals('original content', $data[$key]['content']);
        $this->assertEquals(hash('sha256', 'original content'), $data[$key]['sha256']);
        $this->assertArrayHasKey('timestamp', $data[$key]);
    }

    public function test_store_pre_patch_multiple_entries()
    {
        $rollback = new WPIDS_Rollback();
        $rollback->store_pre_patch('plugin-a', 'file-a.php', 'patch-1', 'content a');
        $rollback->store_pre_patch('plugin-b', 'file-b.php', 'patch-2', 'content b');

        $data = $this->option_store[WPIDS_Rollback::STORE_KEY];
        $this->assertCount(2, $data);
    }

    public function test_restore_returns_content_and_removes_entry()
    {
        $rollback = new WPIDS_Rollback();

        $plugin_slug   = 'test-plugin';
        $relative_path = 'tmp-restore-test.txt';
        $target_path   = WP_PLUGIN_DIR . '/' . $plugin_slug . '/' . $relative_path;

        $dir = dirname( $target_path );
        if ( ! is_dir( $dir ) ) {
            mkdir( $dir, 0777, true );
        }

        $original = 'original file content';
        file_put_contents( $target_path, $original );

        $rollback->store_pre_patch( $plugin_slug, $relative_path, 'patch-restore', $original );

        file_put_contents( $target_path, 'patched content' );

        $result = $rollback->restore( $plugin_slug, $relative_path, 'patch-restore' );
        $this->assertTrue( $result );

        $this->assertEquals( $original, file_get_contents( $target_path ) );

        $data = $this->option_store[WPIDS_Rollback::STORE_KEY];
        $this->assertArrayNotHasKey(
            $plugin_slug . ':' . $relative_path . ':patch-restore',
            $data
        );

        unlink( $target_path );
        @rmdir( dirname( $target_path ) );
    }

    public function test_restore_nonexistent_returns_false()
    {
        $rollback = new WPIDS_Rollback();
        $result = $rollback->restore('nope', 'nope.txt', 'no-such-patch');
        $this->assertFalse($result);
    }

    public function test_get_rollback_data_filters_by_patch_id()
    {
        $rollback = new WPIDS_Rollback();
        $rollback->store_pre_patch('plugin-a', 'file-a.php', 'patch-aaa', 'content a');
        $rollback->store_pre_patch('plugin-b', 'file-b.php', 'patch-bbb', 'content b');

        $filtered = $rollback->get_rollback_data('patch-aaa');
        $this->assertCount(1, $filtered);

        $all = $rollback->get_rollback_data();
        $this->assertCount(2, $all);
    }

    public function test_purge_expired_removes_old_entries()
    {
        $rollback = new WPIDS_Rollback();
        $rollback->store_pre_patch('plugin-a', 'file-a.php', 'patch-1', 'content a');

        $store = &$this->option_store[WPIDS_Rollback::STORE_KEY];
        foreach ($store as $key => &$data) {
            $data['timestamp'] = 1;
        }

        $rollback->purge_expired();

        $this->assertEmpty($this->option_store[WPIDS_Rollback::STORE_KEY]);
    }

    public function test_purge_expired_keeps_recent_entries()
    {
        $rollback = new WPIDS_Rollback();
        $rollback->store_pre_patch('plugin-a', 'file-a.php', 'patch-1', 'content a');

        $rollback->purge_expired();

        $this->assertCount(1, $this->option_store[WPIDS_Rollback::STORE_KEY]);
    }

    public function test_empty_store_does_not_cause_errors()
    {
        $rollback = new WPIDS_Rollback();

        $this->assertIsArray($rollback->get_rollback_data());
        $this->assertCount(0, $rollback->get_rollback_data());

        $rollback->purge_expired();

        $this->assertIsArray($rollback->get_rollback_data());
    }
}
