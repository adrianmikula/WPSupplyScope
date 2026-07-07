<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class ImpactClassifierTest extends PHPUnit\Framework\TestCase
{
    private $classifier;

    protected function setUp(): void
    {
        parent::setUp();
        Monkey\setUp();
        require_once WPIDS_SHARED_DIR . 'wp-compat.php';
        $this->classifier = new WPIDS_Impact_Classifier();
    }

    protected function tearDown(): void
    {
        Monkey\tearDown();
        parent::tearDown();
    }

    public function test_classify_single_adds_business_impact_key(): void
    {
        $patch = array(
            'cve_id'      => 'CVE-2024-1234',
            'library'     => 'vendor/pkg',
            'severity'    => 'high',
            'description' => 'Cross-site scripting vulnerability in the sanitize function.',
        );

        $result = $this->classifier->classify_single( $patch );

        $this->assertArrayHasKey( 'business_impact', $result );
        $this->assertArrayHasKey( 'categories', $result['business_impact'] );
        $this->assertArrayHasKey( 'risk', $result['business_impact'] );
        $this->assertArrayHasKey( 'top_category', $result['business_impact'] );
    }

    public function test_xss_keywords_map_to_defacement(): void
    {
        $patch = array(
            'cve_id'      => 'CVE-2024-5678',
            'library'     => 'vendor/pkg',
            'severity'    => 'medium',
            'description' => 'Stored cross-site scripting allows attackers to inject malicious scripts.',
        );

        $result = $this->classifier->classify_single( $patch );

        $this->assertContains( 'defacement', $result['business_impact']['categories'] );
    }

    public function test_rce_keywords_map_to_ransomware(): void
    {
        $patch = array(
            'cve_id'      => 'CVE-2024-9012',
            'library'     => 'monolog/monolog',
            'severity'    => 'critical',
            'description' => 'Remote code execution in the log parsing component.',
        );

        $result = $this->classifier->classify_single( $patch );

        $this->assertContains( 'ransomware', $result['business_impact']['categories'] );
    }

    public function test_sql_injection_keywords_map_to_ransomware(): void
    {
        $patch = array(
            'cve_id'      => 'CVE-2024-3456',
            'library'     => 'doctrine/dbal',
            'severity'    => 'high',
            'description' => 'SQL injection vulnerability in query builder.',
        );

        $result = $this->classifier->classify_single( $patch );

        $this->assertContains( 'ransomware', $result['business_impact']['categories'] );
    }

    public function test_payment_keywords_map_to_financial_theft(): void
    {
        $patch = array(
            'cve_id'      => 'CVE-2024-7890',
            'library'     => 'woocommerce/woocommerce',
            'severity'    => 'critical',
            'description' => 'Payment bypass in the checkout processing pipeline.',
        );

        $result = $this->classifier->classify_single( $patch );

        $this->assertContains( 'financial_theft', $result['business_impact']['categories'] );
    }

    public function test_information_disclosure_keywords_map_to_data_leak(): void
    {
        $patch = array(
            'cve_id'      => 'CVE-2024-2345',
            'library'     => 'guzzlehttp/guzzle',
            'severity'    => 'medium',
            'description' => 'Information disclosure via path traversal in the file handler.',
        );

        $result = $this->classifier->classify_single( $patch );

        $this->assertContains( 'data_leak', $result['business_impact']['categories'] );
    }

    public function test_credential_keywords_map_to_account_access(): void
    {
        $patch = array(
            'cve_id'      => 'CVE-2024-6789',
            'library'     => 'symfony/security',
            'severity'    => 'critical',
            'description' => 'Authentication bypass allows privilege escalation.',
        );

        $result = $this->classifier->classify_single( $patch );

        $this->assertContains( 'account_access', $result['business_impact']['categories'] );
    }

    public function test_dos_keywords_map_to_outage(): void
    {
        $patch = array(
            'cve_id'      => 'CVE-2024-1111',
            'library'     => 'nikic/fast-route',
            'severity'    => 'high',
            'description' => 'Denial of service via resource exhaustion in route matching.',
        );

        $result = $this->classifier->classify_single( $patch );

        $this->assertContains( 'outage', $result['business_impact']['categories'] );
    }

    public function test_open_redirect_keywords_map_to_defacement(): void
    {
        $patch = array(
            'cve_id'      => 'CVE-2024-2222',
            'library'     => 'vendor/pkg',
            'severity'    => 'medium',
            'description' => 'Open redirect allows phishing via crafted URLs.',
        );

        $result = $this->classifier->classify_single( $patch );

        $this->assertContains( 'defacement', $result['business_impact']['categories'] );
    }

    public function test_critical_severity_returns_critical_risk(): void
    {
        $patch = array(
            'cve_id'      => 'CVE-2024-3333',
            'library'     => 'vendor/pkg',
            'severity'    => 'critical',
            'description' => 'A minor cross-site scripting issue.',
        );

        $result = $this->classifier->classify_single( $patch );

        $this->assertSame( 'critical', $result['business_impact']['risk'] );
    }

    public function test_high_severity_returns_high_risk(): void
    {
        $patch = array(
            'cve_id'      => 'CVE-2024-4444',
            'library'     => 'vendor/pkg',
            'severity'    => 'high',
            'description' => 'A minor cross-site scripting issue.',
        );

        $result = $this->classifier->classify_single( $patch );

        $this->assertSame( 'high', $result['business_impact']['risk'] );
    }

    public function test_medium_severity_returns_medium_risk(): void
    {
        $patch = array(
            'cve_id'      => 'CVE-2024-5555',
            'library'     => 'vendor/pkg',
            'severity'    => 'medium',
            'description' => 'A minor cross-site scripting issue.',
        );

        $result = $this->classifier->classify_single( $patch );

        $this->assertSame( 'medium', $result['business_impact']['risk'] );
    }

    public function test_ransomware_category_upgrades_risk_to_critical(): void
    {
        $patch = array(
            'cve_id'      => 'CVE-2024-6666',
            'library'     => 'vendor/pkg',
            'severity'    => 'medium',
            'description' => 'SQL injection flaw in the database layer.',
        );

        $result = $this->classifier->classify_single( $patch );

        $this->assertSame( 'critical', $result['business_impact']['risk'] );
    }

    public function test_unknown_description_defaults_to_data_leak(): void
    {
        $patch = array(
            'cve_id'      => 'CVE-2024-7777',
            'library'     => 'vendor/pkg',
            'severity'    => 'low',
            'description' => 'General improvement to code quality and maintainability.',
        );

        $result = $this->classifier->classify_single( $patch );

        $this->assertContains( 'data_leak', $result['business_impact']['categories'] );
        $this->assertSame( 'data_leak', $result['business_impact']['top_category'] );
    }

    public function test_missing_severity_defaults_to_medium_risk(): void
    {
        $patch = array(
            'cve_id'      => 'CVE-2024-8888',
            'library'     => 'vendor/pkg',
            'description' => 'Cross-site scripting in admin panel.',
        );

        $result = $this->classifier->classify_single( $patch );

        $this->assertSame( 'medium', $result['business_impact']['risk'] );
    }

    public function test_classify_patches_handles_multiple_patches(): void
    {
        $patches = array(
            array(
                'cve_id'      => 'CVE-2024-1001',
                'library'     => 'vendor/a',
                'severity'    => 'critical',
                'description' => 'Remote code execution vulnerability.',
            ),
            array(
                'cve_id'      => 'CVE-2024-1002',
                'library'     => 'vendor/b',
                'severity'    => 'low',
                'description' => 'Cross-site scripting vulnerability.',
            ),
        );

        $results = $this->classifier->classify_patches( $patches );

        $this->assertCount( 2, $results );
        $this->assertSame( 'critical', $results[0]['business_impact']['risk'] );
        $this->assertContains( 'ransomware', $results[0]['business_impact']['categories'] );
        $this->assertContains( 'defacement', $results[1]['business_impact']['categories'] );
    }

    public function test_top_category_is_first_matched(): void
    {
        $patch = array(
            'cve_id'      => 'CVE-2024-9999',
            'library'     => 'vendor/pkg',
            'severity'    => 'high',
            'description' => 'SQL injection with authentication bypass in admin panel.',
        );

        $result = $this->classifier->classify_single( $patch );

        $this->assertSame( 'account_access', $result['business_impact']['top_category'] );
        $this->assertContains( 'ransomware', $result['business_impact']['categories'] );
        $this->assertContains( 'account_access', $result['business_impact']['categories'] );
    }

    public function test_classify_source_findings_adds_business_impact(): void
    {
        $tmp_dir = sys_get_temp_dir() . '/wpids-test-source-' . uniqid();
        mkdir( $tmp_dir, 0755, true );
        file_put_contents(
            $tmp_dir . '/plugin.php',
            "<?php\n\$key = 'sk-test12345678901234567890';\n"
        );

        $findings = $this->classifier->classify_source_findings( $tmp_dir, 'test-plugin/test-plugin.php' );

        $this->assertNotEmpty( $findings );
        foreach ( $findings as $finding ) {
            $this->assertArrayHasKey( 'business_impact', $finding );
            $this->assertArrayHasKey( 'categories', $finding['business_impact'] );
            $this->assertArrayHasKey( 'risk', $finding['business_impact'] );
            $this->assertArrayHasKey( 'top_category', $finding['business_impact'] );
            $this->assertTrue( $finding['source'] );
            $this->assertSame( 'test-plugin/test-plugin.php', $finding['plugin'] );
        }

        $this->cleanup_temp_dir( $tmp_dir );
    }

    private function cleanup_temp_dir( string $dir ): void
    {
        $it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator( $dir, RecursiveDirectoryIterator::SKIP_DOTS ),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ( $it as $file ) {
            $file->isDir() ? rmdir( $file->getPathname() ) : unlink( $file->getPathname() );
        }
        rmdir( $dir );
    }
}

class SourceScannerTest extends PHPUnit\Framework\TestCase
{
    private $scanner;

    protected function setUp(): void
    {
        parent::setUp();
        $this->scanner = new WPIDS_Source_Scanner();
    }

    public function test_detects_hardcoded_api_key(): void
    {
        $tmp_dir = $this->create_scan_fixture( array(
            'plugin.php' => "<?php\n\$api = 'AIzaSyDummyKey1234567890123456789';\n",
        ) );

        $findings = $this->scanner->scan_directory( $tmp_dir );

        $this->assertNotEmpty( $findings );
        $types = array_unique( array_column( $findings, 'type' ) );
        $this->assertContains( 'secrets', $types );

        $this->cleanup_temp_dir( $tmp_dir );
    }

    public function test_detects_dangerous_eval_usage(): void
    {
        $tmp_dir = $this->create_scan_fixture( array(
            'plugin.php' => "<?php\n\$result = eval( \$input );\n",
        ) );

        $findings = $this->scanner->scan_directory( $tmp_dir );

        $this->assertNotEmpty( $findings );
        $types = array_unique( array_column( $findings, 'type' ) );
        $this->assertContains( 'dangerous_code', $types );

        $this->cleanup_temp_dir( $tmp_dir );
    }

    public function test_detects_assert_usage(): void
    {
        $tmp_dir = $this->create_scan_fixture( array(
            'plugin.php' => "<?php\nassert( \$something );\n",
        ) );

        $findings = $this->scanner->scan_directory( $tmp_dir );

        $this->assertNotEmpty( $findings );
        $types = array_unique( array_column( $findings, 'type' ) );
        $this->assertContains( 'dangerous_code', $types );

        $this->cleanup_temp_dir( $tmp_dir );
    }

    public function test_detects_insecure_http_call(): void
    {
        $tmp_dir = $this->create_scan_fixture( array(
            'plugin.php' => "<?php\nwp_remote_get( 'http://example.com/api' );\n",
        ) );

        $findings = $this->scanner->scan_directory( $tmp_dir );

        $this->assertNotEmpty( $findings );
        $types = array_unique( array_column( $findings, 'type' ) );
        $this->assertContains( 'insecure_network', $types );

        $this->cleanup_temp_dir( $tmp_dir );
    }

    public function test_detects_file_get_contents_with_http(): void
    {
        $tmp_dir = $this->create_scan_fixture( array(
            'plugin.php' => "<?php\nfile_get_contents( 'http://evil.com/payload' );\n",
        ) );

        $findings = $this->scanner->scan_directory( $tmp_dir );

        $this->assertNotEmpty( $findings );
        $types = array_unique( array_column( $findings, 'type' ) );
        $this->assertContains( 'insecure_network', $types );

        $this->cleanup_temp_dir( $tmp_dir );
    }

    public function test_detects_base64_decode_on_superglobal(): void
    {
        $tmp_dir = $this->create_scan_fixture( array(
            'plugin.php' => "<?php\nbase64_decode( \$_REQUEST['data'] );\n",
        ) );

        $findings = $this->scanner->scan_directory( $tmp_dir );

        $this->assertNotEmpty( $findings );
        $types = array_unique( array_column( $findings, 'type' ) );
        $this->assertContains( 'dangerous_code', $types );

        $this->cleanup_temp_dir( $tmp_dir );
    }

    public function test_skips_vendor_test_directories(): void
    {
        $tmp_dir = $this->create_scan_fixture( array(
            'plugin.php' => "<?php\n\$safe = true;\n",
            'vendor/pkg/tests/TestCase.php' => "<?php\neval( \$malicious );\n",
            'vendor/pkg/src/Lib.php' => "<?php\n\$valid = true;\n",
        ) );

        $findings = $this->scanner->scan_directory( $tmp_dir );

        $files = array_unique( array_column( $findings, 'file' ) );
        $this->assertNotContains( '/vendor/pkg/tests/TestCase.php', $files );

        $this->cleanup_temp_dir( $tmp_dir );
    }

    public function test_scans_vendor_secrets_even_in_vendor(): void
    {
        $tmp_dir = $this->create_scan_fixture( array(
            'vendor/pkg/src/Lib.php' => "<?php\n\$key = 'sk-test12345678901234567890';\n",
        ) );

        $findings = $this->scanner->scan_directory( $tmp_dir );

        $this->assertNotEmpty( $findings );
        $types = array_unique( array_column( $findings, 'type' ) );
        $this->assertContains( 'secrets', $types );

        $this->cleanup_temp_dir( $tmp_dir );
    }

    public function test_returns_empty_for_clean_code(): void
    {
        $tmp_dir = $this->create_scan_fixture( array(
            'plugin.php' => "<?php\n\$greeting = 'Hello, world!';\n",
        ) );

        $findings = $this->scanner->scan_directory( $tmp_dir );

        $this->assertEmpty( $findings );

        $this->cleanup_temp_dir( $tmp_dir );
    }

    public function test_empty_directory_returns_empty(): void
    {
        $tmp_dir = sys_get_temp_dir() . '/wpids-test-empty-' . uniqid();
        mkdir( $tmp_dir, 0755, true );

        $findings = $this->scanner->scan_directory( $tmp_dir );

        $this->assertEmpty( $findings );

        rmdir( $tmp_dir );
    }

    public function test_respects_max_depth(): void
    {
        $tmp_dir = $this->create_scan_fixture( array(
            'a.php'             => "<?php\neval( \$x );\n",
            'sub/b.php'         => "<?php\neval( \$x );\n",
            'sub/sub/c.php'     => "<?php\neval( \$x );\n",
            'sub/sub/sub/d.php' => "<?php\neval( \$x );\n",
        ) );

        $findings = $this->scanner->scan_directory( $tmp_dir );

        $files = array_column( $findings, 'file' );
        $this->assertContains( '/a.php', $files );
        $this->assertContains( '/sub/b.php', $files );
        $this->assertContains( '/sub/sub/c.php', $files );
        $this->assertNotContains( '/sub/sub/sub/d.php', $files );

        $this->cleanup_temp_dir( $tmp_dir );
    }

    private function create_scan_fixture( array $files ): string
    {
        $tmp_dir = sys_get_temp_dir() . '/wpids-test-scan-' . uniqid();
        foreach ( $files as $relative => $content ) {
            $path = $tmp_dir . '/' . $relative;
            $dir  = dirname( $path );
            if ( ! is_dir( $dir ) ) {
                mkdir( $dir, 0755, true );
            }
            file_put_contents( $path, $content );
        }
        return $tmp_dir;
    }

    private function cleanup_temp_dir( string $dir ): void
    {
        if ( ! is_dir( $dir ) ) {
            return;
        }
        $it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator( $dir, RecursiveDirectoryIterator::SKIP_DOTS ),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ( $it as $file ) {
            $file->isDir() ? rmdir( $file->getPathname() ) : unlink( $file->getPathname() );
        }
        rmdir( $dir );
    }
}
