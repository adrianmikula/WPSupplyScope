<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

if ( ! class_exists( 'WP_Query' ) ) {
    class WP_Query {
        public $posts = [];
        public $post_count = 0;
        public function have_posts() { return false; }
    }
}

class HealthCheckTest extends PHPUnit\Framework\TestCase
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
        Functions\when('ini_get')->justReturn('');
    }

    protected function tearDown(): void
    {
        Monkey\tearDown();
        parent::tearDown();
    }

    public function test_http_check_passes_on_200()
    {
        $check = new WPIDS_Health_Check();
        $result = $check->run();

        $this->assertTrue($result['http']);
    }

    public function test_http_check_fails_on_500()
    {
        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 500],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(500);

        $check = new WPIDS_Health_Check();
        $result = $check->run();

        $this->assertFalse($result['http']);
    }

    public function test_http_check_fails_on_wp_error()
    {
        Functions\when('wp_remote_get')->justReturn(new WP_Error('timeout', 'Connection timed out'));
        Functions\when('is_wp_error')->alias(function ($v) {
            return $v instanceof WP_Error;
        });

        $check = new WPIDS_Health_Check();
        $result = $check->run();

        $this->assertFalse($result['http']);
    }

    public function test_http_check_passes_on_redirect()
    {
        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 302],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(302);

        $check = new WPIDS_Health_Check();
        $result = $check->run();

        $this->assertTrue($result['http']);
    }

    public function test_php_log_check_passes_when_no_log_file_configured()
    {
        $check = new WPIDS_Health_Check();
        $result = $check->run();

        $this->assertTrue($result['php_log']);
        $this->assertTrue($result['passed']);
    }

    public function test_overall_passed_is_false_when_http_fails()
    {
        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 500],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(500);

        $check = new WPIDS_Health_Check();
        $result = $check->run();

        $this->assertFalse($result['passed']);
    }

    public function test_probes_are_skipped_when_no_probes_configured()
    {
        Functions\when('get_option')->alias(function ($key, $default = false) {
            if ($key === 'wpids_health_probes') return [];
            return $default;
        });
        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 200],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);

        $check = new WPIDS_Health_Check();
        $result = $check->run();

        $this->assertTrue($result['probes']);
    }

    public function test_probes_fail_when_expected_content_missing()
    {
        Functions\when('get_option')->alias(function ($key, $default = false) {
            if ($key === 'wpids_health_probes') {
                return [
                    ['url' => 'https://example.com/cart/', 'expect_contains' => 'woocomcart'],
                ];
            }
            return $default;
        });
        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 200, 'body' => 'missing expected content'],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_body')->justReturn('missing expected content');

        $check = new WPIDS_Health_Check();
        $result = $check->run();

        $this->assertFalse($result['probes']);
        $this->assertFalse($result['passed']);
    }

    public function test_probes_skip_empty_urls()
    {
        Functions\when('get_option')->alias(function ($key, $default = false) {
            if ($key === 'wpids_health_probes') {
                return [
                    ['url' => '', 'expect_contains' => 'foo'],
                ];
            }
            return $default;
        });

        $check = new WPIDS_Health_Check();
        $result = $check->run();

        $this->assertTrue($result['probes']);
        $this->assertTrue($result['passed']);
    }

    public function test_get_probes_returns_option_value()
    {
        $probes = [
            ['url' => 'https://example.com/cart/', 'expect_contains' => 'cart'],
        ];
        Functions\when('get_option')->alias(function ($key, $default = false) use ($probes) {
            if ($key === 'wpids_health_probes') return $probes;
            return $default;
        });

        $check = new WPIDS_Health_Check();
        $result = $check->get_probes();

        $this->assertCount(1, $result);
        $this->assertEquals('https://example.com/cart/', $result[0]['url']);
    }

    public function test_refresh_probes_sets_empty_when_no_pages()
    {
        Functions\when('get_option')->alias(function ($key, $default = false) {
            if ($key === 'wpids_health_probes') return [];
            return $default;
        });
        Functions\when('update_option')->justReturn(true);
        Functions\when('WP_Query')->justReturn(new class {
            public $posts = [];
            public function have_posts() { return false; }
        });

        $check = new WPIDS_Health_Check();
        $probes = $check->refresh_probes();

        $this->assertIsArray($probes);
        $this->assertCount(0, $probes);
    }

    public function test_overall_passed_is_false_when_probes_fail()
    {
        Functions\when('get_option')->alias(function ($key, $default = false) {
            if ($key === 'wpids_health_probes') {
                return [
                    ['url' => 'https://example.com/cart/', 'expect_contains' => 'not_found'],
                ];
            }
            return $default;
        });
        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 200, 'body' => 'nope'],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_body')->justReturn('nope');

        $check = new WPIDS_Health_Check();
        $result = $check->run();

        $this->assertFalse($result['probes']);
        $this->assertFalse($result['passed']);
    }

    public function test_targeted_probe_passes_with_expected_marker()
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 200, 'body' => 'contains expected marker'],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_body')->justReturn('contains expected marker');

        $check = new WPIDS_Health_Check();
        $result = $check->run(['probe' => [
            'path' => '/checkout/',
            'expect_response_contains' => 'expected marker',
        ]]);

        $this->assertTrue($result['passed']);
    }

    public function test_targeted_probe_fails_on_wp_error()
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('wp_remote_get')->justReturn(new WP_Error('timeout', 'Connection timed out'));
        Functions\when('is_wp_error')->alias(function ($v) {
            return $v instanceof WP_Error;
        });

        $check = new WPIDS_Health_Check();
        $result = $check->run(['probe' => [
            'path' => '/checkout/',
        ]]);

        $this->assertFalse($result['passed']);
    }
}
