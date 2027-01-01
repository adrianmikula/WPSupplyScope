<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class MainPluginTest extends PHPUnit\Framework\TestCase
{
    private static $loaded = false;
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
        Functions\when('get_bloginfo')->justReturn('6.7');
        Functions\when('set_transient')->justReturn(true);
        Functions\when('get_transient')->justReturn(false);

        if (!self::$loaded) {
            Functions\when('add_action')->justReturn(null);
            Functions\when('register_activation_hook')->justReturn(null);
            Functions\when('register_deactivation_hook')->justReturn(null);
            Functions\when('plugin_dir_path')->alias(function ($path) {
                return dirname($path) . '/';
            });
            Functions\when('plugin_basename')->alias(function ($path) {
                return basename(dirname($path)) . '/' . basename($path);
            });

            set_error_handler(function ($severity, $message) {
                if ($severity === E_WARNING && stripos($message, 'constant') !== false) {
                    return true;
                }
                return false;
            });
            require dirname(__DIR__) . '/free/codemedic-supplyscope.php';
            restore_error_handler();
            self::$loaded = true;
        }
    }

    protected function tearDown(): void
    {
        Monkey\tearDown();
        parent::tearDown();
    }

    public function test_cmss_activation_schedules_cron_when_not_scheduled()
    {
        Functions\when('wp_next_scheduled')->justReturn(false);
        $scheduled = [];
        Functions\when('wp_schedule_event')->alias(function ($time, $freq, $hook) use (&$scheduled) {
            $scheduled = ['freq' => $freq, 'hook' => $hook];
        });

        cmss_activation();

        $this->assertSame('hourly', $scheduled['freq']);
        $this->assertSame('cmss_hourly_discovery', $scheduled['hook']);
    }

    public function test_cmss_activation_skips_if_already_scheduled()
    {
        Functions\when('wp_next_scheduled')->justReturn(123456789);
        $called = false;
        Functions\when('wp_schedule_event')->alias(function () use (&$called) {
            $called = true;
        });

        cmss_activation();

        $this->assertFalse($called);
    }

    public function test_cmss_deactivation_unschedules_cron()
    {
        Functions\when('wp_next_scheduled')->justReturn(123456789);
        $unscheduled = null;
        Functions\when('wp_unschedule_event')->alias(function ($time, $hook) use (&$unscheduled) {
            $unscheduled = ['time' => $time, 'hook' => $hook];
        });

        cmss_deactivation();

        $this->assertSame(123456789, $unscheduled['time']);
        $this->assertSame('cmss_hourly_discovery', $unscheduled['hook']);
    }

    public function test_cmss_deactivation_handles_no_scheduled_event()
    {
        Functions\when('wp_next_scheduled')->justReturn(false);
        $called = false;
        Functions\when('wp_unschedule_event')->alias(function () use (&$called) {
            $called = true;
        });

        cmss_deactivation();

        $this->assertFalse($called);
    }

    public function test_cmss_do_discovery_returns_early_on_empty_packages()
    {
        Functions\when('cmss_get_active_plugins')->justReturn([]);
        Functions\when('__')->alias(function ($text) {
            return $text;
        });

        cmss_do_discovery();

        $this->assertArrayNotHasKey('cmss_available_patches', $this->option_store);
        $this->assertArrayNotHasKey('cmss_last_run', $this->option_store);
    }

    public function test_cmss_do_discovery_fetches_and_stores_patches()
    {
        $fixture_dir = __DIR__ . '/_fixtures/plugins/sample-plugin';
        Functions\when('cmss_get_active_plugins')->justReturn([
            ['file' => 'sample-plugin/sample-plugin.php', 'dir' => $fixture_dir . '/', 'name' => 'Sample Plugin'],
        ]);

        $osv_body = json_encode([
            'results' => [
                [
                    'vulns' => [
                        [
                            'id'      => 'CVE-2024-TEST',
                            'summary' => 'Test vulnerability in test/lib',
                            'aliases' => ['CVE-2024-TEST'],
                            'database_specific' => [
                                'severity' => 'HIGH',
                            ],
                        ],
                    ],
                ],
            ],
        ]);
        Functions\when('wp_remote_post')->justReturn([
            'response' => ['code' => 200],
            'headers'  => [],
            'body'     => $osv_body,
        ]);
        Functions\when('is_wp_error')->alias(function ($v) {
            return $v instanceof WP_Error;
        });
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_json_encode')->justReturn($osv_body);

        $vuln_detail = json_encode(array(
            'id'      => 'GHSA-test-test-test',
            'aliases' => array( 'CVE-2024-TEST' ),
            'summary' => 'Test vulnerability in test/lib',
            'published' => '2024-01-01T00:00:00Z',
            'database_specific' => array( 'severity' => 'HIGH' ),
            'affected' => array(
                array(
                    'ranges' => array(
                        array(
                            'events' => array(
                                array( 'introduced' => '0' ),
                                array( 'fixed' => '1.2.3' ),
                            ),
                        ),
                    ),
                ),
            ),
        ));
        Functions\when('wp_remote_get')->alias(function ( $url ) use ( $vuln_detail ) {
            $body = ( strpos( $url, 'api.osv.dev/v1/vulns/' ) !== false ) ? $vuln_detail : '{}';
            return array(
                'response' => array( 'code' => 200 ),
                'headers'  => array(),
                'body'     => $body,
            );
        });
        Functions\when('wp_remote_retrieve_body')->alias(function ( $response ) use ( $osv_body ) {
            return isset( $response['body'] ) ? $response['body'] : $osv_body;
        });
        Functions\when('wp_remote_head')->justReturn(array(
            'response' => array( 'code' => 404 ),
            'headers'  => array(),
            'body'     => '',
        ));
        Functions\when('wp_remote_retrieve_header')->justReturn('');
        Functions\when('get_plugins')->justReturn(array(
            'sample-plugin/sample-plugin.php' => array( 'Name' => 'Sample Plugin' ),
        ));
        Functions\when('__')->alias(function ( $text ) {
            return $text;
        });

        cmss_do_discovery();

        $this->assertArrayHasKey('cmss_available_patches', $this->option_store);
        $this->assertArrayHasKey('cmss_last_run', $this->option_store);
        $patches = $this->option_store['cmss_available_patches'];
        $this->assertCount(1, $patches);
        $this->assertSame('CVE-2024-TEST', $patches[0]['patch_id']);
    }

    public function test_cmss_do_discovery_handles_api_error()
    {
        $fixture_dir = __DIR__ . '/_fixtures/plugins/sample-plugin';
        Functions\when('cmss_get_active_plugins')->justReturn([
            ['file' => 'sample-plugin/sample-plugin.php', 'dir' => $fixture_dir . '/', 'name' => 'Sample Plugin'],
        ]);
        Functions\when('wp_remote_post')->justReturn(new WP_Error('api_error', 'API unavailable'));
        Functions\when('is_wp_error')->alias(function ($v) {
            return $v instanceof WP_Error;
        });

        cmss_do_discovery();

        $this->assertArrayNotHasKey('cmss_available_patches', $this->option_store);
    }

}
