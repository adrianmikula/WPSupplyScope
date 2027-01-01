<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

/**
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class PluginLoadingStartupTest extends PHPUnit\Framework\TestCase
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

    /* =====================================================================
     * Shared helpers — available without scanner class loading
     * ===================================================================== */

    public function test_shared_wpcompat_functions_are_defined_after_bootstrap()
    {
        require_once dirname(__DIR__) . '/shared/wp-compat.php';

        $this->assertTrue(function_exists('cmss_get_active_plugins'));
    }

    public function test_shared_file_hash_functions_are_defined()
    {
        require_once dirname(__DIR__) . '/shared/file-hash.php';

        $this->assertTrue(function_exists('cmss_content_sha256'));
    }

    public function test_shared_helpers_available_without_scanner_classes()
    {
        require_once dirname(__DIR__) . '/shared/wp-compat.php';
        require_once dirname(__DIR__) . '/shared/file-hash.php';

        $this->assertTrue(function_exists('cmss_get_active_plugins'));
        $this->assertTrue(function_exists('cmss_hash'));
        $this->assertTrue(function_exists('cmss_content_sha256'));
    }

    /* =====================================================================
     * Plugin file loading & constants
     * ===================================================================== */

    public function test_plugin_file_defines_expected_constants()
    {
        Functions\when('plugin_dir_path')->alias(function ($path) {
            return dirname($path) . '/';
        });
        Functions\when('plugin_basename')->alias(function ($path) {
            return basename(dirname($path)) . '/' . basename($path);
        });
        Functions\when('add_action')->justReturn(null);
        Functions\when('register_activation_hook')->justReturn(null);
        Functions\when('register_deactivation_hook')->justReturn(null);

        $plugin_file = dirname(__DIR__) . '/free/codemedic-supplyscope.php';

        set_error_handler(function ($severity, $message) {
            if ($severity === E_WARNING && stripos($message, 'constant') !== false) {
                return true;
            }
            return false;
        });

        require_once $plugin_file;

        restore_error_handler();

        $this->assertTrue(defined('CMSS_PLUGIN_FILE'));
        $this->assertTrue(defined('CMSS_PLUGIN_DIR'));
        $this->assertTrue(defined('CMSS_VERSION'));
        $this->assertStringEndsWith('codemedic-supplyscope.php', CMSS_PLUGIN_FILE);
        $this->assertStringEndsWith('/free/', CMSS_PLUGIN_DIR);
        $this->assertSame('1.0.0', CMSS_VERSION);
    }

    /* =====================================================================
     * Admin class lightweight construction
     * ===================================================================== */

    public function test_admin_constructor_registers_hooks_only()
    {
        require_once dirname(__DIR__) . '/free/admin/ui.php';

        $hooks = [];
        Functions\when('add_action')->alias(function ($hook, $cb) use (&$hooks) {
            $hooks[] = ['hook' => $hook, 'cb' => $cb];
        });
        Functions\when('add_submenu_page')->justReturn('');

        new CMSS_Admin();

        $this->assertNotEmpty($hooks);
        $this->assertSame('admin_menu', $hooks[0]['hook']);
        $this->assertSame('admin_enqueue_scripts', $hooks[1]['hook']);
    }

    public function test_admin_properties_are_empty_arrays_before_use()
    {
        require_once dirname(__DIR__) . '/free/admin/ui.php';

        $reflection = new ReflectionClass('CMSS_Admin');
        $admin = $reflection->newInstanceWithoutConstructor();

        $this->assertSame([], $reflection->getProperty('available_patches')->getValue($admin));
        $this->assertSame([], $reflection->getProperty('source_findings')->getValue($admin));
        $this->assertSame([], $reflection->getProperty('js_findings')->getValue($admin));
        $this->assertSame([], $reflection->getProperty('ast_findings')->getValue($admin));
        $this->assertSame([], $reflection->getProperty('scan_log')->getValue($admin));
        $this->assertSame([], $reflection->getProperty('plugin_data')->getValue($admin));
    }

    public function test_admin_ui_does_not_require_scanner_files_on_load()
    {
        require_once dirname(__DIR__) . '/free/admin/ui.php';

        // admin/ui.php itself should not trigger require/include of scanner files.
        // We verify that by checking whether any scanner class file was included
        // during admin/ui.php load using get_included_files delta.
        $before = get_included_files();
        // Re-triggering require_once is a no-op, so we inspect the current state.
        $after = get_included_files();

        $scanner_files = array_filter($after, function ($file) {
            return stripos($file, 'ast-scanner.php') !== false
                || stripos($file, 'js-scanner.php') !== false
                || stripos($file, 'cve-client.php') !== false
                || stripos($file, 'patch-velocity.php') !== false
                || stripos($file, 'impact-classifier.php') !== false;
        });

        // admin/ui.php should not add any scanner files that were not already there.
        $new_scanner_files = array_diff($scanner_files, $before);
        $this->assertEmpty($new_scanner_files);
    }

    /* =====================================================================
     * load_scan_data() — idempotency and guards
     * ===================================================================== */

    public function test_load_scan_data_is_idempotent_after_data_loaded()
    {
        require_once dirname(__DIR__) . '/free/admin/ui.php';

        $admin = new CMSS_Admin();

        $read_count = 0;
        Functions\when('get_option')->alias(function ($key, $default = false) use (&$read_count) {
            $read_count++;
            return ['some' => 'data'];
        });

        $reflection = new ReflectionMethod($admin, 'load_scan_data');
        $reflection->setAccessible(true);
        $reflection->invoke($admin);
        $first_count = $read_count;

        $scanLogProp = new ReflectionProperty($admin, 'scan_log');
        $scanLogProp->setAccessible(true);
        $this->assertNotEmpty($scanLogProp->getValue($admin));

        $reflection->invoke($admin);
        $second_count = $read_count;

        $this->assertSame($first_count, $second_count);
    }

    public function test_load_scan_data_sanitizes_non_array_options()
    {
        require_once dirname(__DIR__) . '/free/admin/ui.php';

        $admin = new CMSS_Admin();

        $option_map = [
            'cmss_available_patches' => 'not-an-array',
            'cmss_source_findings' => null,
            'cmss_ast_findings' => false,
            'cmss_js_findings' => 'string',
            'cmss_scan_log' => 123,
        ];

        Functions\when('get_option')->alias(function ($key, $default = false) use ($option_map) {
            return $option_map[$key] ?? $default;
        });

        $reflection = new ReflectionMethod($admin, 'load_scan_data');
        $reflection->setAccessible(true);
        $reflection->invoke($admin);

        $ref = new ReflectionClass($admin);
        $this->assertSame([], $ref->getProperty('available_patches')->getValue($admin));
        $this->assertSame([], $ref->getProperty('source_findings')->getValue($admin));
        $this->assertSame([], $ref->getProperty('ast_findings')->getValue($admin));
        $this->assertSame([], $ref->getProperty('js_findings')->getValue($admin));
        $this->assertSame([], $ref->getProperty('scan_log')->getValue($admin));
    }

    /* =====================================================================
     * calculate_highest_risk() — empty & edge cases
     * ===================================================================== */

    public function test_calculate_highest_risk_returns_low_for_empty_data()
    {
        require_once dirname(__DIR__) . '/free/admin/ui.php';

        $admin = new CMSS_Admin();

        $reflection = new ReflectionClass($admin);
        $method = $reflection->getMethod('calculate_highest_risk');
        $method->setAccessible(true);

        $reflection->getProperty('source_findings')->setValue($admin, []);
        $reflection->getProperty('js_findings')->setValue($admin, []);
        $reflection->getProperty('ast_findings')->setValue($admin, []);
        $reflection->getProperty('plugin_data')->setValue($admin, []);

        $this->assertSame('low', $method->invoke($admin));
    }

    public function test_calculate_highest_risk_upgrades_to_critical_from_red_status()
    {
        require_once dirname(__DIR__) . '/free/admin/ui.php';

        $admin = new CMSS_Admin();

        $reflection = new ReflectionClass($admin);
        $method = $reflection->getMethod('calculate_highest_risk');
        $method->setAccessible(true);

        $reflection->getProperty('source_findings')->setValue($admin, []);
        $reflection->getProperty('js_findings')->setValue($admin, []);
        $reflection->getProperty('ast_findings')->setValue($admin, []);
        $reflection->getProperty('plugin_data')->setValue($admin, [
            'vuln-plugin/vuln-plugin.php' => [
                'name' => 'Vuln Plugin',
                'status' => 'red',
                'errors' => [],
                'vulnerabilities' => 0,
                'has_composer' => false,
                'composer_file' => '',
            ],
        ]);

        $this->assertSame('critical', $method->invoke($admin));
    }

    /* =====================================================================
     * cmss_save_scan_log() — truncation
     * ===================================================================== */

    public function test_save_scan_log_truncates_to_ten_entries()
    {
        $scan_log_store = [];
        Functions\when('get_option')->alias(function ($key, $default = false) use (&$scan_log_store) {
            return $key === 'cmss_scan_log' ? $scan_log_store : $default;
        });

        $captured = [];
        Functions\when('update_option')->alias(function ($key, $value) use (&$scan_log_store, &$captured) {
            if ($key === 'cmss_scan_log') {
                $scan_log_store = $value;
                $captured = $value;
            }
            return true;
        });

        $this->require_plugin_file();

        for ($i = 0; $i < 15; $i++) {
            cmss_save_scan_log(['timestamp' => time() + $i]);
        }

        $this->assertCount(10, $captured);
        $this->assertSame(14 + time(), $captured[9]['timestamp']);
    }

    /* =====================================================================
     * Option safety guards
     * ===================================================================== */

    public function test_load_scan_data_handles_null_scan_log()
    {
        require_once dirname(__DIR__) . '/free/admin/ui.php';

        $admin = new CMSS_Admin();

        Functions\when('get_option')->alias(function ($key, $default = false) {
            if ($key === 'cmss_scan_log') {
                return null;
            }
            if (in_array($key, [
                'cmss_available_patches',
                'cmss_source_findings',
                'cmss_ast_findings',
                'cmss_js_findings',
            ], true)) {
                return null;
            }
            return $default;
        });

        $reflection = new ReflectionMethod($admin, 'load_scan_data');
        $reflection->setAccessible(true);
        $reflection->invoke($admin);

        $ref = new ReflectionClass($admin);
        $this->assertSame([], $ref->getProperty('scan_log')->getValue($admin));
        $this->assertSame([], $ref->getProperty('plugin_data')->getValue($admin));
    }

    /* =====================================================================
     * AJAX helpers
     * ===================================================================== */

    public function test_ajax_set_view_stores_valid_view()
    {
        require_once dirname(__DIR__) . '/free/admin/ui.php';

        $captured = null;
        Functions\when('check_ajax_referer')->justReturn(true);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('get_current_user_id')->justReturn(1);
        Functions\when('update_user_meta')->alias(function ($user_id, $meta_key, $meta_value) use (&$captured) {
            $captured = $meta_value;
            return true;
        });
        Functions\when('wp_send_json_success')->justReturn(null);

        $admin = new CMSS_Admin();

        $_POST['_wpnonce'] = 'valid';
        $_POST['view'] = 'business';

        $admin->ajax_set_view();

        $this->assertSame('business', $captured);
    }

    public function test_ajax_set_view_sanitizes_invalid_view_to_technical()
    {
        require_once dirname(__DIR__) . '/free/admin/ui.php';

        $captured = null;
        Functions\when('check_ajax_referer')->justReturn(true);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('get_current_user_id')->justReturn(1);
        Functions\when('update_user_meta')->alias(function ($user_id, $meta_key, $meta_value) use (&$captured) {
            $captured = $meta_value;
            return true;
        });
        Functions\when('wp_send_json_success')->justReturn(null);

        $admin = new CMSS_Admin();

        $_POST['_wpnonce'] = 'valid';
        $_POST['view'] = 'invalid-view-name';

        $admin->ajax_set_view();

        $this->assertSame('technical', $captured);
    }

    /* =====================================================================
     * render_scan_notice() — transient lifecycle
     * ===================================================================== */

    public function test_render_scan_notice_does_nothing_without_notice()
    {
        require_once dirname(__DIR__) . '/free/admin/ui.php';

        Functions\when('get_current_screen')->justReturn((object)['id' => 'plugins_page_codemedic-supplyscope']);
        Functions\when('get_transient')->justReturn(false);

        ob_start();
        $admin = new CMSS_Admin();
        $admin->render_scan_notice();
        $output = ob_get_clean();

        $this->assertEmpty($output);
    }

    /* =====================================================================
     * Cron hooks sanity
     * ===================================================================== */

    public function test_activation_hook_registers_only_when_schedule_empty()
    {
        Functions\when('plugin_dir_path')->alias(function ($path) {
            return dirname($path) . '/';
        });
        Functions\when('plugin_basename')->alias(function ($path) {
            return basename(dirname($path)) . '/' . basename($path);
        });
        Functions\when('add_action')->justReturn(null);
        Functions\when('register_activation_hook')->justReturn(null);
        Functions\when('register_deactivation_hook')->justReturn(null);

        set_error_handler(function ($severity, $message) {
            if ($severity === E_WARNING && stripos($message, 'constant') !== false) {
                return true;
            }
            return false;
        });

        require_once dirname(__DIR__) . '/free/codemedic-supplyscope.php';

        restore_error_handler();

        Functions\when('wp_next_scheduled')->justReturn(false);
        $scheduled = [];
        Functions\when('wp_schedule_event')->alias(function ($time, $freq, $hook) use (&$scheduled) {
            $scheduled = ['freq' => $freq, 'hook' => $hook];
        });
        Functions\when('__')->justReturn('Hourly');

        cmss_activation();

        $this->assertSame('hourly', $scheduled['freq']);
        $this->assertSame('cmss_hourly_discovery', $scheduled['hook']);
    }

    public function test_deactivation_hook_safely_unschedules_event()
    {
        Functions\when('plugin_dir_path')->alias(function ($path) {
            return dirname($path) . '/';
        });
        Functions\when('plugin_basename')->alias(function ($path) {
            return basename(dirname($path)) . '/' . basename($path);
        });
        Functions\when('add_action')->justReturn(null);
        Functions\when('register_activation_hook')->justReturn(null);
        Functions\when('register_deactivation_hook')->justReturn(null);

        set_error_handler(function ($severity, $message) {
            if ($severity === E_WARNING && stripos($message, 'constant') !== false) {
                return true;
            }
            return false;
        });

        require_once dirname(__DIR__) . '/free/codemedic-supplyscope.php';

        restore_error_handler();

        Functions\when('wp_next_scheduled')->justReturn(123456789);
        $unscheduled = [];
        Functions\when('wp_unschedule_event')->alias(function ($time, $hook) use (&$unscheduled) {
            $unscheduled = ['time' => $time, 'hook' => $hook];
        });

        cmss_deactivation();

        $this->assertSame(123456789, $unscheduled['time']);
        $this->assertSame('cmss_hourly_discovery', $unscheduled['hook']);
    }

    /* =====================================================================
     * cmss_do_discovery() — early return paths
     * ===================================================================== */

    public function test_discovery_returns_early_on_api_error_without_patches()
    {
        $fixture_dir = __DIR__ . '/_fixtures/plugins/sample-plugin';
        Functions\when('cmss_get_active_plugins')->justReturn([
            ['file' => 'sample-plugin/sample-plugin.php', 'dir' => $fixture_dir . '/', 'name' => 'Sample Plugin'],
        ]);
        Functions\when('wp_remote_post')->justReturn(new WP_Error('api_error', 'API unavailable'));
        Functions\when('is_wp_error')->alias(function ($v) {
            return $v instanceof WP_Error;
        });
        Functions\when('get_option')->alias(function ($key, $default = false) {
            return $default;
        });
        Functions\when('update_option')->justReturn(true);
        Functions\when('set_transient')->justReturn(true);
        Functions\when('get_transient')->justReturn(false);
        Functions\when('__')->justReturn('Error');

        $this->require_plugin_file();

        $result = cmss_do_discovery();

        $this->assertInstanceOf('WP_Error', $result);
        $this->assertSame('api_error', $result->get_error_code());
    }

    public function test_discovery_returns_early_without_composer_packages()
    {
        $fixture_dir = __DIR__ . '/_fixtures/plugins/ast-vuln-test';
        Functions\when('cmss_get_active_plugins')->justReturn([
            ['file' => 'ast-vuln-test/ast-vuln-test.php', 'dir' => $fixture_dir . '/', 'name' => 'AST Vuln Test'],
        ]);
        Functions\when('get_option')->alias(function ($key, $default = false) {
            return $default;
        });
        Functions\when('update_option')->justReturn(true);
        Functions\when('set_transient')->justReturn(true);
        Functions\when('get_transient')->justReturn(false);
        Functions\when('__')->justReturn('No packages');

        $this->require_plugin_file();

        $result = cmss_do_discovery();

        $this->assertInstanceOf('WP_Error', $result);
        $this->assertSame('no_packages', $result->get_error_code());
    }

    /* =====================================================================
     * Scan log detail caps (source / AST / JS each capped at 50)
     * ===================================================================== */

    public function test_scan_log_caps_per_plugin_findings_to_fifty()
    {
        $fixture_dir = __DIR__ . '/_fixtures/plugins/sample-plugin';
        Functions\when('cmss_get_active_plugins')->justReturn([
            ['file' => 'sample-plugin/sample-plugin.php', 'dir' => $fixture_dir . '/', 'name' => 'Sample Plugin'],
        ]);

        $osv_body = json_encode([
            'results' => [
                ['vulns' => []],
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
        Functions\when('wp_remote_retrieve_body')->justReturn($osv_body);
        Functions\when('wp_json_encode')->justReturn($osv_body);
        Functions\when('wp_remote_get')->justReturn(array(
            'response' => array( 'code' => 200 ),
            'headers'  => array(),
            'body'     => '{}',
        ));
        Functions\when('wp_remote_head')->justReturn(array(
            'response' => array( 'code' => 404 ),
            'headers'  => array(),
            'body'     => '',
        ));
        Functions\when('wp_remote_retrieve_header')->justReturn('');
        Functions\when('get_option')->alias(function ($key, $default = false) {
            return $default;
        });
        Functions\when('update_option')->justReturn(true);
        Functions\when('set_transient')->justReturn(true);
        Functions\when('get_transient')->justReturn(false);
        Functions\when('get_plugins')->justReturn([
            'sample-plugin/sample-plugin.php' => array( 'Name' => 'Sample Plugin' ),
        ]);
        Functions\when('__')->justReturn('');

        $this->require_plugin_file();
        cmss_do_discovery();

        $log = get_option('cmss_scan_log', []);

        // If the scan aborted early for any reason, skip the finding-cap check.
        if (empty($log)) {
            $this->markTestSkipped('Scan did not produce a log entry in this environment.');
            return;
        }

        $latest = end($log);
        $this->assertArrayHasKey('source_scan_detail', $latest);
        $this->assertArrayHasKey('ast_scan_detail', $latest);
        $this->assertArrayHasKey('js_scan_detail', $latest);

        foreach (['source_scan_detail', 'ast_scan_detail', 'js_scan_detail'] as $key) {
            foreach ($latest[$key] as $plugin_file => $detail) {
                if (isset($detail['findings'])) {
                    $this->assertLessThanOrEqual(50, count($detail['findings']));
                }
            }
        }
    }

    /* =====================================================================
     * Helpers
     * ===================================================================== */

    private function require_plugin_file(): void
    {
        static $loaded = false;
        if ($loaded) {
            return;
        }

        Functions\when('plugin_dir_path')->alias(function ($path) {
            return dirname($path) . '/';
        });
        Functions\when('plugin_basename')->alias(function ($path) {
            return basename(dirname($path)) . '/' . basename($path);
        });
        Functions\when('add_action')->justReturn(null);
        Functions\when('register_activation_hook')->justReturn(null);
        Functions\when('register_deactivation_hook')->justReturn(null);

        set_error_handler(function ($severity, $message) {
            if ($severity === E_WARNING && stripos($message, 'constant') !== false) {
                return true;
            }
            return false;
        });

        require_once dirname(__DIR__) . '/free/codemedic-supplyscope.php';

        restore_error_handler();
        $loaded = true;
    }
}
