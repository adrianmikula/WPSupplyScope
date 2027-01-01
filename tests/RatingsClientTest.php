<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class RatingsClientTest extends PHPUnit\Framework\TestCase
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

    public function test_submit_is_opt_in_and_does_not_post_by_default()
    {
        Functions\when('get_option')->justReturn(false);
        Functions\expect('wp_remote_post')->never();

        $client = new CMSS_Ratings_Client('https://example.supabase.co/functions/v1');
        $sent = $client->submit_scan_summaries(
            array(
                array('file' => 'akismet/akismet.php', 'version' => '5.3.2', 'name' => 'Akismet'),
            ),
            array(),
            array(),
            array(),
            array()
        );

        $this->assertFalse($sent);
    }

    public function test_submit_sends_non_blocking_anonymized_payload_without_pii_paths_or_secrets()
    {
        $captured_url  = null;
        $captured_args = null;

        Functions\when('get_option')->alias(function ($key, $default = false) {
            return $key === CMSS_Ratings_Client::OPTION_SHARE_SUMMARIES ? true : $default;
        });
        Functions\when('home_url')->justReturn('https://secret-client-site.internal/admin');
        Functions\when('get_bloginfo')->justReturn('6.7.1');
        Functions\when('wp_json_encode')->alias('json_encode');
        Functions\when('wp_remote_post')->alias(function ($url, $args) use (&$captured_url, &$captured_args) {
            $captured_url  = $url;
            $captured_args = $args;
            return array('response' => array('code' => 200));
        });

        $client = new CMSS_Ratings_Client('https://example.supabase.co/functions/v1');
        $sent = $client->submit_scan_summaries(
            array(
                array('file' => 'vulnerable-plugin/vulnerable-plugin.php', 'version' => '2.4.1', 'name' => 'Vuln Plugin'),
                array('file' => 'clean-plugin/clean-plugin.php', 'version' => '1.0.0', 'name' => 'Clean Plugin'),
            ),
            array(
                array(
                    'plugin'          => 'vulnerable-plugin/vulnerable-plugin.php',
                    'severity'        => 'critical',
                    'cve_id'          => 'CVE-2026-0001',
                    'file'            => '/var/www/html/wp-content/plugins/vulnerable-plugin/vendor/lib.php',
                    'secret'          => 'sk_live_SUPER_SECRET_KEY_12345',
                    'business_impact' => array(
                        'risk'       => 'critical',
                        'categories' => array('account_access', 'data_leak', 'invalid_cat'),
                    ),
                ),
            ),
            array(
                array(
                    'plugin'     => 'vulnerable-plugin',
                    'risk'       => 'medium',
                    'file'       => '/var/www/html/wp-content/plugins/vulnerable-plugin/admin.php',
                    'snippet'    => 'eval($_POST["cmd"]);',
                    'categories' => array('data_leak'),
                ),
            ),
            array(
                array(
                    'plugin'     => 'vulnerable-plugin',
                    'risk'       => 'high',
                    'file'       => '/var/www/html/wp-content/plugins/vulnerable-plugin/ajax.php',
                    'categories' => array('ransomware'),
                ),
            ),
            array(
                array(
                    'plugin' => 'vulnerable-plugin',
                    'risk'   => 'low',
                    'file'   => '/var/www/html/wp-content/plugins/vulnerable-plugin/assets/app.js',
                ),
            )
        );

        $this->assertTrue($sent);
        $this->assertSame('https://example.supabase.co/functions/v1/ingest-plugin-scan', $captured_url);
        $this->assertFalse($captured_args['blocking']);
        $this->assertArrayHasKey('user-agent', $captured_args);
        $this->assertStringStartsWith('CodeMedic-SupplyScope/', $captured_args['user-agent']);
        $this->assertStringNotContainsString('secret-client-site.internal', $captured_args['user-agent']);

        $raw_json = $captured_args['body'];
        // Verify zero leakage of site URL, file paths, secret tokens, or code snippets.
        $this->assertStringNotContainsString('secret-client-site.internal', $raw_json);
        $this->assertStringNotContainsString('/var/www/html', $raw_json);
        $this->assertStringNotContainsString('sk_live_SUPER_SECRET_KEY_12345', $raw_json);
        $this->assertStringNotContainsString('eval($_POST', $raw_json);

        $decoded = json_decode($raw_json, true);
        $this->assertSame(cmss_hash('https://secret-client-site.internal/admin'), $decoded['site_env_hash']);
        $this->assertSame('6.7.1', $decoded['wp_version']);
        $this->assertCount(2, $decoded['plugins']);

        $vuln = $decoded['plugins'][0];
        $this->assertSame('vulnerable-plugin', $vuln['plugin_slug']);
        $this->assertSame('2.4.1', $vuln['plugin_version']);
        $this->assertSame('red', $vuln['risk_level']);
        $this->assertSame(1, $vuln['critical_count']);
        $this->assertSame(1, $vuln['high_count']);
        $this->assertSame(1, $vuln['medium_count']);
        $this->assertSame(1, $vuln['low_count']);
        $this->assertSame(1, $vuln['cve_count']);
        $this->assertSame(1, $vuln['ast_count']);
        $this->assertSame(1, $vuln['source_count']);
        $this->assertSame(1, $vuln['js_count']);
        $this->assertSame(41.0, (float) $vuln['security_score']);
        $this->assertContains('data_leak', $vuln['top_impact_categories']);
        $this->assertNotContains('invalid_cat', $vuln['top_impact_categories']);

        $clean = $decoded['plugins'][1];
        $this->assertSame('clean-plugin', $clean['plugin_slug']);
        $this->assertSame('green', $clean['risk_level']);
        $this->assertSame(100.0, (float) $clean['security_score']);
    }

    public function test_fetch_ratings_is_opt_in_and_returns_empty_by_default()
    {
        Functions\when('get_option')->justReturn(false);
        Functions\expect('wp_remote_post')->never();

        $client  = new CMSS_Ratings_Client('https://example.supabase.co/functions/v1');
        $ratings = $client->fetch_ratings(array(
            array('slug' => 'akismet', 'version' => '5.3.2'),
        ));

        $this->assertSame(array(), $ratings);
    }

    public function test_fetch_ratings_parses_exact_stale_and_unscanned_entries()
    {
        Functions\when('get_option')->alias(function ($key, $default = false) {
            return $key === CMSS_Ratings_Client::OPTION_RATINGS_ENABLED ? true : $default;
        });
        Functions\when('wp_json_encode')->alias('json_encode');
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_body')->justReturn(json_encode(array(
            'ratings' => array(
                'akismet' => array(
                    'match_type'            => 'exact',
                    'requested_version'     => '5.3.2',
                    'scanned_version'       => '5.3.2',
                    'risk_level'            => 'green',
                    'avg_security_score'    => 98.5,
                    'counts'                => array('critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0.2, 'cve' => 0, 'ast' => 0, 'source' => 0.2, 'js' => 0),
                    'top_impact_categories' => array('data_leak'),
                    'scan_count'            => 42,
                    'unique_sites'          => 38,
                    'last_scanned_at'       => '2027-01-01T12:00:00Z',
                ),
                'woocommerce' => array(
                    'match_type'            => 'stale_version',
                    'requested_version'     => '9.5.0',
                    'scanned_version'       => '9.4.1',
                    'risk_level'            => 'yellow',
                    'avg_security_score'    => 76.0,
                    'counts'                => array('critical' => 0, 'high' => 0, 'medium' => 2, 'low' => 1, 'cve' => 1, 'ast' => 1, 'source' => 1, 'js' => 0),
                    'top_impact_categories' => array('supply_chain'),
                    'scan_count'            => 15,
                    'unique_sites'          => 12,
                    'last_scanned_at'       => '2026-12-28T10:00:00Z',
                ),
                'brand-new-plugin' => array(
                    'match_type'            => 'unscanned',
                    'requested_version'     => '1.0.0',
                    'scanned_version'       => null,
                    'risk_level'            => 'unknown',
                    'avg_security_score'    => null,
                    'counts'                => array(),
                    'top_impact_categories' => array(),
                    'scan_count'            => 0,
                    'unique_sites'          => 0,
                    'last_scanned_at'       => null,
                ),
            ),
        )));
        Functions\when('wp_remote_post')->justReturn(array('response' => array('code' => 200)));

        $client  = new CMSS_Ratings_Client('https://example.supabase.co/functions/v1');
        $ratings = $client->fetch_ratings(array(
            array('slug' => 'akismet', 'version' => '5.3.2'),
            array('slug' => 'woocommerce', 'version' => '9.5.0'),
            array('slug' => 'brand-new-plugin', 'version' => '1.0.0'),
        ));

        $this->assertCount(3, $ratings);
        $this->assertSame('exact', $ratings['akismet']['match_type']);
        $this->assertSame('green', $ratings['akismet']['risk_level']);
        $this->assertSame(42, $ratings['akismet']['scan_count']);

        $this->assertSame('stale_version', $ratings['woocommerce']['match_type']);
        $this->assertSame('9.4.1', $ratings['woocommerce']['scanned_version']);
        $this->assertSame('9.5.0', $ratings['woocommerce']['requested_version']);

        $this->assertSame('unscanned', $ratings['brand-new-plugin']['match_type']);
        $this->assertNull($ratings['brand-new-plugin']['scanned_version']);
    }

    public function test_fetch_ratings_degrades_gracefully_on_timeout_and_5xx()
    {
        Functions\when('get_option')->alias(function ($key, $default = false) {
            return $key === CMSS_Ratings_Client::OPTION_RATINGS_ENABLED ? true : $default;
        });
        Functions\when('wp_json_encode')->alias('json_encode');

        // Timeout / WP_Error case
        Functions\when('wp_remote_post')->justReturn(new WP_Error('http_request_failed', 'Operation timed out'));
        Functions\when('is_wp_error')->justReturn(true);

        $client = new CMSS_Ratings_Client('https://example.supabase.co/functions/v1');
        $this->assertSame(array(), $client->fetch_ratings(array(
            array('slug' => 'akismet', 'version' => '5.3.2'),
        )));

        // HTTP 503 case
        Functions\when('wp_remote_post')->justReturn(array('response' => array('code' => 503)));
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(503);

        $this->assertSame(array(), $client->fetch_ratings(array(
            array('slug' => 'akismet', 'version' => '5.3.2'),
        )));
    }

    public function test_build_scan_payload_counts_single_file_plugin_findings()
    {
        Functions\when('home_url')->justReturn('https://example.test');
        Functions\when('get_bloginfo')->justReturn('6.7.1');

        $client  = new CMSS_Ratings_Client('https://example.supabase.co/functions/v1');
        $payload = $client->build_scan_payload(
            array(
                array('file' => 'hello.php', 'version' => '1.7.2', 'name' => 'Hello Dolly'),
            ),
            array(),
            array(
                array('plugin' => 'hello', 'risk' => 'high', 'categories' => array('account_access')),
            ),
            array(),
            array()
        );

        $this->assertCount(1, $payload['plugins']);
        $this->assertSame('hello', $payload['plugins'][0]['plugin_slug']);
        $this->assertSame('red', $payload['plugins'][0]['risk_level']);
        $this->assertSame(1, $payload['plugins'][0]['high_count']);
        $this->assertSame(1, $payload['plugins'][0]['source_count']);
    }
}
