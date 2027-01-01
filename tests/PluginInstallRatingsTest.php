<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class PluginInstallRatingsTest extends PHPUnit\Framework\TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Monkey\setUp();

        Functions\when('__')->returnArg();
        Functions\when('esc_html__')->returnArg();
        Functions\when('esc_html')->alias(function ($text) {
            return htmlspecialchars((string) $text, ENT_QUOTES, 'UTF-8');
        });
        Functions\when('esc_attr')->alias(function ($text) {
            return htmlspecialchars((string) $text, ENT_QUOTES, 'UTF-8');
        });
    }

    protected function tearDown(): void
    {
        Monkey\tearDown();
        parent::tearDown();
    }

    public function test_opt_in_disabled_makes_no_requests_and_renders_no_badges()
    {
        Functions\when('get_option')->justReturn(false);
        Functions\expect('wp_remote_post')->never();
        Functions\expect('wp_enqueue_style')->never();
        Functions\expect('wp_enqueue_script')->never();

        $ui = new CMSS_Plugin_Install_Ratings(new CMSS_Ratings_Client('https://example.supabase.co/functions/v1'));

        $res = (object) array(
            'plugins' => array(
                array('slug' => 'akismet', 'version' => '5.3.2'),
            ),
        );
        $this->assertSame($res, $ui->prefetch_ratings($res, 'query_plugins', array()));

        $links = array('<a href="#">Install Now</a>');
        $this->assertSame($links, $ui->add_rating_badge($links, array('slug' => 'akismet', 'version' => '5.3.2')));

        $ui->enqueue_assets('plugin-install.php');
    }

    public function test_enqueue_assets_scoped_strictly_to_plugin_install_page()
    {
        Functions\when('get_option')->alias(function ($key, $default = false) {
            return $key === CMSS_Ratings_Client::OPTION_RATINGS_ENABLED ? true : $default;
        });
        Functions\when('plugins_url')->alias(function ($path) {
            return 'https://site.test/wp-content/plugins/codemedic-supplyscope/' . $path;
        });

        $enqueued_styles  = array();
        $enqueued_scripts = array();
        Functions\when('wp_enqueue_style')->alias(function ($handle) use (&$enqueued_styles) {
            $enqueued_styles[] = $handle;
        });
        Functions\when('wp_enqueue_script')->alias(function ($handle) use (&$enqueued_scripts) {
            $enqueued_scripts[] = $handle;
        });

        $ui = new CMSS_Plugin_Install_Ratings(new CMSS_Ratings_Client('https://example.supabase.co/functions/v1'));

        // Other admin pages must not load assets
        $ui->enqueue_assets('plugins.php');
        $ui->enqueue_assets('index.php');
        $this->assertEmpty($enqueued_styles);
        $this->assertEmpty($enqueued_scripts);

        // plugin-install.php loads both CSS and JS
        $ui->enqueue_assets('plugin-install.php');
        $this->assertSame(array('cmss-plugin-install-ratings'), $enqueued_styles);
        $this->assertSame(array('cmss-plugin-install-ratings'), $enqueued_scripts);
    }

    public function test_prefetch_uses_transients_and_batches_only_cache_misses_in_one_request()
    {
        Functions\when('get_option')->alias(function ($key, $default = false) {
            return $key === CMSS_Ratings_Client::OPTION_RATINGS_ENABLED ? true : $default;
        });
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('wp_json_encode')->alias('json_encode');

        $akismet_key = CMSS_Plugin_Install_Ratings::transient_key('akismet', '5.3.2');
        $transients  = array(
            $akismet_key => array(
                'match_type'            => 'exact',
                'requested_version'     => '5.3.2',
                'scanned_version'       => '5.3.2',
                'risk_level'            => 'green',
                'avg_security_score'    => 99.0,
                'counts'                => array('critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'cve' => 0, 'ast' => 0, 'source' => 0, 'js' => 0),
                'top_impact_categories' => array(),
                'scan_count'            => 10,
                'unique_sites'          => 8,
                'last_scanned_at'       => '2027-01-01T00:00:00Z',
            ),
        );
        $set_ttls = array();

        Functions\when('get_transient')->alias(function ($key) use (&$transients) {
            return $transients[ $key ] ?? false;
        });
        Functions\when('set_transient')->alias(function ($key, $val, $ttl) use (&$transients, &$set_ttls) {
            $transients[ $key ] = $val;
            $set_ttls[ $key ]   = $ttl;
            return true;
        });

        $post_calls    = 0;
        $captured_body = null;
        Functions\when('wp_remote_post')->alias(function ($url, $args) use (&$post_calls, &$captured_body) {
            $post_calls++;
            $captured_body = json_decode($args['body'], true);
            return array('response' => array('code' => 200));
        });
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_body')->justReturn(json_encode(array(
            'ratings' => array(
                'woocommerce' => array(
                    'match_type'            => 'stale_version',
                    'requested_version'     => '9.5.0',
                    'scanned_version'       => '9.4.1',
                    'risk_level'            => 'yellow',
                    'avg_security_score'    => 78.5,
                    'counts'                => array('critical' => 0, 'high' => 0, 'medium' => 1.5, 'low' => 2, 'cve' => 1, 'ast' => 0.5, 'source' => 2, 'js' => 0),
                    'top_impact_categories' => array('supply_chain'),
                    'scan_count'            => 20,
                    'unique_sites'          => 15,
                    'last_scanned_at'       => '2026-12-29T00:00:00Z',
                ),
                'unscanned-plug' => array(
                    'match_type'            => 'unscanned',
                    'requested_version'     => '0.1.0',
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

        $ui  = new CMSS_Plugin_Install_Ratings(new CMSS_Ratings_Client('https://example.supabase.co/functions/v1'));
        $res = (object) array(
            'plugins' => array(
                array('slug' => 'akismet', 'version' => '5.3.2'),
                array('slug' => 'woocommerce', 'version' => '9.5.0'),
                array('slug' => 'unscanned-plug', 'version' => '0.1.0'),
            ),
        );

        $ui->prefetch_ratings($res, 'query_plugins', array());

        $this->assertSame(1, $post_calls);
        $this->assertCount(2, $captured_body['plugins']); // akismet was a cache hit

        $woo_key       = CMSS_Plugin_Install_Ratings::transient_key('woocommerce', '9.5.0');
        $unscanned_key = CMSS_Plugin_Install_Ratings::transient_key('unscanned-plug', '0.1.0');
        $this->assertSame(CMSS_Plugin_Install_Ratings::TTL_SCANNED, $set_ttls[ $woo_key ]);
        $this->assertSame(CMSS_Plugin_Install_Ratings::TTL_UNSCANNED, $set_ttls[ $unscanned_key ]);
    }

    public function test_badge_rendering_for_exact_stale_unscanned_and_output_escaping()
    {
        $ui = new CMSS_Plugin_Install_Ratings(new CMSS_Ratings_Client('https://example.supabase.co/functions/v1'));

        // Exact match (red)
        $exact_html = $ui->render_badge_html('demo-plugin', '1.2.3', array(
            'match_type'            => 'exact',
            'requested_version'     => '1.2.3',
            'scanned_version'       => '1.2.3',
            'risk_level'            => 'red',
            'avg_security_score'    => 35.0,
            'counts'                => array('critical' => 1, 'high' => 2, 'medium' => 0, 'low' => 0, 'cve' => 1, 'ast' => 1, 'source' => 1, 'js' => 0),
            'top_impact_categories' => array('account_access', 'data_leak'),
            'scan_count'            => 12,
            'unique_sites'          => 9,
            'last_scanned_at'       => '2027-01-01T00:00:00Z',
        ));
        $this->assertStringContainsString('cmss-rating-badge--red', $exact_html);
        $this->assertStringContainsString('High Risk', $exact_html);
        $this->assertStringContainsString('Exact version match: v1.2.3', $exact_html);
        $this->assertStringContainsString('Account Access', $exact_html);
        $this->assertStringContainsString('role="tooltip"', $exact_html);
        $this->assertStringContainsString('aria-describedby=', $exact_html);

        // Stale version match (yellow)
        $stale_html = $ui->render_badge_html('woocommerce', '9.5.0', array(
            'match_type'            => 'stale_version',
            'requested_version'     => '9.5.0',
            'scanned_version'       => '9.4.1',
            'risk_level'            => 'yellow',
            'avg_security_score'    => 78.5,
            'counts'                => array('critical' => 0, 'high' => 0, 'medium' => 1.5, 'low' => 0, 'cve' => 1, 'ast' => 0, 'source' => 0.5, 'js' => 0),
            'top_impact_categories' => array('supply_chain'),
            'scan_count'            => 20,
            'unique_sites'          => 15,
            'last_scanned_at'       => '2026-12-29T00:00:00Z',
        ));
        $this->assertStringContainsString('cmss-rating-badge--yellow', $stale_html);
        $this->assertStringContainsString('cmss-rating-badge--stale', $stale_html);
        $this->assertStringContainsString('Based on v9.4.1 — does not cover v9.5.0 yet', $stale_html);

        // Unscanned (?)
        $unscanned_html = $ui->render_badge_html('new-plugin', '1.0.0', array(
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
        ));
        $this->assertStringContainsString('cmss-rating-badge--unknown', $unscanned_html);
        $this->assertStringContainsString('>?<', $unscanned_html);
        $this->assertStringContainsString('No automated scan data exists for this plugin yet', $unscanned_html);

        // XSS escaping check
        $xss_html = $ui->render_badge_html('bad"><script>alert(1)</script>', '1.0"><img src=x>', array(
            'match_type'            => 'stale_version',
            'requested_version'     => '1.0"><img src=x>',
            'scanned_version'       => '0.9<script>alert(2)</script>',
            'risk_level'            => 'yellow',
            'avg_security_score'    => 70.0,
            'counts'                => array(),
            'top_impact_categories' => array(),
            'scan_count'            => 1,
            'unique_sites'          => 1,
            'last_scanned_at'       => '<b>2027</b>',
        ));
        $this->assertStringNotContainsString('<script>', $xss_html);
        $this->assertStringNotContainsString('<img src=x>', $xss_html);
        $this->assertStringNotContainsString('<b>2027</b>', $xss_html);

        // Unavailable state (API outage) distinguishes from unscanned
        $unavail_html = $ui->render_badge_html('outage-plugin', '1.0.0', array(
            'match_type'            => 'unavailable',
            'requested_version'     => '1.0.0',
            'scanned_version'       => null,
            'risk_level'            => 'unknown',
            'avg_security_score'    => null,
            'counts'                => array(),
            'top_impact_categories' => array(),
            'scan_count'            => 0,
            'unique_sites'          => 0,
            'last_scanned_at'       => null,
        ));
        $this->assertStringContainsString('cmss-rating-badge--unknown', $unavail_html);
        $this->assertStringContainsString('Security rating service is temporarily unavailable', $unavail_html);
        $this->assertStringNotContainsString('No automated scan data exists', $unavail_html);
    }

    public function test_prefetch_skips_block_directory_searches()
    {
        Functions\when('get_option')->justReturn(true);
        Functions\expect('wp_remote_post')->never();

        $ui  = new CMSS_Plugin_Install_Ratings(new CMSS_Ratings_Client('https://example.supabase.co/functions/v1'));
        $res = (object) array(
            'plugins' => array(
                array('slug' => 'some-block', 'version' => '1.0.0'),
            ),
        );

        $this->assertSame($res, $ui->prefetch_ratings($res, 'query_plugins', (object) array('block' => 'slider')));
        $this->assertSame($res, $ui->prefetch_ratings($res, 'query_plugins', array('block' => 'slider')));
    }
}
