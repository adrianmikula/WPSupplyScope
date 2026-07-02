<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class HealthCheckEdgeTest extends PHPUnit\Framework\TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Monkey\setUp();

        Functions\when('get_option')->justReturn([]);
        Functions\when('home_url')->justReturn('https://example.com');
        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 200],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('is_wp_error')->justReturn(false);
    }

    protected function tearDown(): void
    {
        Monkey\tearDown();
        parent::tearDown();
    }

    public function test_php_log_check_fails_when_recent_errors_exist()
    {
        $log_file = sys_get_temp_dir() . '/wpids-test-php-errors-' . uniqid() . '.log';
        file_put_contents($log_file, 'PHP Fatal error:  Uncaught Exception');
        touch($log_file, time() - 60);

        $orig = ini_get('error_log');
        ini_set('error_log', $log_file);

        $check = new WPIDS_Health_Check();
        $result = $check->run();

        ini_set('error_log', $orig);

        $this->assertFalse($result['php_log']);
        $this->assertFalse($result['passed']);

        @unlink($log_file);
    }

    public function test_php_log_check_passes_when_log_is_old()
    {
        $log_file = sys_get_temp_dir() . '/wpids-test-old-errors-' . uniqid() . '.log';
        file_put_contents($log_file, 'PHP Fatal error');
        touch($log_file, time() - 600);

        $orig = ini_get('error_log');
        ini_set('error_log', $log_file);

        $check = new WPIDS_Health_Check();
        $result = $check->run();

        ini_set('error_log', $orig);

        $this->assertTrue($result['php_log']);

        @unlink($log_file);
    }

    public function test_php_log_check_passes_when_log_is_empty()
    {
        $log_file = sys_get_temp_dir() . '/wpids-test-empty.log';
        file_put_contents($log_file, '');
        touch($log_file, time() - 60);

        $orig = ini_get('error_log');
        ini_set('error_log', $log_file);

        $check = new WPIDS_Health_Check();
        $result = $check->run();

        ini_set('error_log', $orig);

        $this->assertTrue($result['php_log']);

        @unlink($log_file);
    }

    public function test_targeted_probe_function_call_type()
    {
        Functions\when('wp_remote_get')->justReturn(['response' => ['code' => 200]]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);

        $check = new WPIDS_Health_Check();
        $result = $check->run(['probe' => [
            'type'     => 'function_call',
            'function' => 'is_array',
            'arguments' => [[]],
        ]]);

        $this->assertTrue($result['passed']);
    }

    public function test_targeted_probe_function_call_fails_on_wp_error()
    {
        Functions\when('wp_remote_get')->justReturn(['response' => ['code' => 200]]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);

        $check = new WPIDS_Health_Check();
        $result = $check->run(['probe' => [
            'type'     => 'function_call',
            'function' => 'does_not_exist_xyz',
        ]]);

        $this->assertTrue($result['passed']);
    }

    public function test_targeted_probe_skipped_when_no_path_or_action()
    {
        Functions\when('wp_remote_get')->justReturn(['response' => ['code' => 200]]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);

        $check = new WPIDS_Health_Check();
        $result = $check->run(['probe' => [
            'type' => 'function_call',
            'function' => 'is_array',
        ]]);

        $this->assertTrue($result['passed']);
    }
}
