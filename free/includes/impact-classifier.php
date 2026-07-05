<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_Impact_Classifier {

    const IMPACT_CATEGORIES = array(
        'account_access' => array(
            'label'       => 'Account Access',
            'icon'        => 'dashicons-admin-users',
            'risk_label'  => 'Credential Theft / Session Hijacking',
            'description' => 'Attackers could steal user credentials, hijack admin sessions, or bypass authentication to gain privileged access.',
        ),
        'data_leak' => array(
            'label'       => 'Data Leak',
            'icon'        => 'dashicons-privacy',
            'risk_label'  => 'Sensitive Data Exposure',
            'description' => 'Customer PII, internal source code, API secrets, or business-critical data could be exposed to unauthorized parties.',
        ),
        'financial_theft' => array(
            'label'       => 'Financial Theft',
            'icon'        => 'dashicons-money-alt',
            'risk_label'  => 'Direct Monetary Loss',
            'description' => 'Attackers could divert payments, steal WooCommerce transaction data, commit invoice fraud, or drain financial accounts.',
        ),
        'ransomware' => array(
            'label'       => 'Ransomware / Destruction',
            'icon'        => 'dashicons-shield',
            'risk_label'  => 'File Encryption / Site Destruction',
            'description' => 'Attackers could encrypt site files, delete database tables, or hold your site hostage for ransom.',
        ),
        'outage' => array(
            'label'       => 'Service Outage',
            'icon'        => 'dashicons-clock',
            'risk_label'  => 'Site Downtime / Denial of Service',
            'description' => 'Attackers could crash the site, exhaust server resources, or disable critical plugin functionality.',
        ),
        'defacement' => array(
            'label'       => 'Defacement / Reputation',
            'icon'        => 'dashicons-flag',
            'risk_label'  => 'Visual Manipulation / Malicious Redirects',
            'description' => 'Attackers could alter your site appearance, inject scam content, redirect visitors, or damage brand trust.',
        ),
        'supply_chain' => array(
            'label'       => 'Supply Chain',
            'icon'        => 'dashicons-networking',
            'risk_label'  => 'Third-Party Library Vulnerability',
            'description' => 'Vulnerable third-party libraries bundled with the plugin could compromise your site.',
        ),
    );

    const CVSS_THRESHOLDS = array(
        'critical' => 9.0,
        'high'     => 7.0,
        'medium'   => 4.0,
        'low'      => 0.0,
    );

    private $keyword_rules;

    public function __construct() {
        $this->keyword_rules = $this->build_keyword_rules();
    }

    public function classify_patches( array $patches ): array {
        $classified = array();
        foreach ( $patches as $patch ) {
            $classified[] = $this->classify_single( $patch );
        }
        return $classified;
    }

    public function classify_single( array $patch ): array {
        $description = isset( $patch['description'] ) ? strtolower( $patch['description'] ) : '';
        $cve_id      = isset( $patch['cve_id'] ) ? strtolower( $patch['cve_id'] ) : '';
        $severity    = isset( $patch['severity'] ) ? strtolower( $patch['severity'] ) : '';
        $library     = isset( $patch['library'] ) ? strtolower( $patch['library'] ) : '';
        $text        = $description . ' ' . $cve_id . ' ' . $library;

        $categories = $this->match_categories( $text );
        $risk       = $this->determine_risk( $severity, $categories, $description );

        $patch['business_impact'] = array(
            'categories'    => $categories,
            'risk'          => $risk,
            'top_category'  => ! empty( $categories ) ? $categories[0] : 'data_leak',
        );

        return $patch;
    }

    public function classify_source_findings( string $plugin_dir, string $plugin_slug ): array {
        $findings = array();
        $scanner  = new WPIDS_Source_Scanner();
        $results  = $scanner->scan_directory( $plugin_dir );

        foreach ( $results as $result ) {
            $result['plugin']           = $plugin_slug;
            $result['source']           = true;
            $result['business_impact']  = array(
                'categories'   => $result['categories'],
                'risk'         => $result['risk'],
                'top_category' => $result['categories'][0],
            );
            $findings[] = $result;
        }

        return $findings;
    }

    private function match_categories( string $text ): array {
        $matched = array();
        foreach ( $this->keyword_rules as $category => $patterns ) {
            foreach ( $patterns as $pattern ) {
                if ( preg_match( $pattern, $text ) ) {
                    $matched[] = $category;
                    break;
                }
            }
        }
        if ( empty( $matched ) ) {
            $matched[] = 'data_leak';
        }
        return array_values( array_unique( $matched ) );
    }

    private function determine_risk( string $severity, array $categories, string $description ): string {
        $high_impact_cats = array( 'ransomware', 'financial_theft' );
        $has_high_impact  = ! empty( array_intersect( $categories, $high_impact_cats ) );

        if ( $severity === 'critical' || $has_high_impact ) {
            return 'critical';
        }
        if ( $severity === 'high' ) {
            return 'high';
        }
        return 'medium';
    }

    private function build_keyword_rules(): array {
        return array(
            'account_access' => array(
                '/\\b(password|credential|session|auth|bypass|login|oauth|token|jwt|csrf|saml)\\b/i',
                '/\\b(privilege escalation|authentication bypass|account takeover|session fixation)\\b/i',
            ),
            'data_leak' => array(
                '/\\b(information disclosure|information exposure|path traversal|directory traversal|ssrf|file inclusion)\\b/i',
                '/\\b(sensitive data|data leak|data exposure|pii|personally identifiable)\\b/i',
                '/\\b(serialization|deserialization|xxe|xml external entity)\\b/i',
                '/\\b(memory leak|buffer overread|out of bounds)\\b/i',
            ),
            'financial_theft' => array(
                '/\\b(payment|invoice|financial|transaction|woocommerce|stripe|paypal|ecommerce|shopping cart)\\b/i',
                '/\\b(price manipulation|order manipulation|refund|payment bypass)\\b/i',
            ),
            'ransomware' => array(
                '/\\b(remote code execution|rce|code execution|arbitrary code)\\b/i',
                '/\\b(arbitrary file|file write|file upload|unrestricted upload|zip slip|archive extraction)\\b/i',
                '/\\b(command injection|os command|shell injection|deserialization rce)\\b/i',
                '/\\b(sql injection|sqli|database|query injection)\\b/i',
            ),
            'outage' => array(
                '/\\b(denial of service|dos|ddos|resource exhaustion|crash|hang|infinite loop)\\b/i',
                '/\\b(memory corruption|segfault|null pointer|assertion)\\b/i',
            ),
            'defacement' => array(
                '/\\b(cross.site scripting|xss|injection|html injection|javascript injection)\\b/i',
                '/\\b(open redirect|url redirect|phishing|clickjacking)\\b/i',
                '/\\b(cross.site request forgery|csrf|xsrf)\\b/i',
            ),
        );
    }
}


class WPIDS_Source_Scanner {

    const SCAN_PATTERNS = array(
        'secrets' => array(
            'label'      => 'Hardcoded API Key / Secret',
            'risk'       => 'high',
            'categories' => array( 'account_access', 'data_leak' ),
            'patterns'   => array(
                '/AIza[0-9A-Za-z\\-_]{35}/',
                '/sk-[a-zA-Z0-9]{20,}/',
                '/ghp_[a-zA-Z0-9]{36}/',
                '/gho_[a-zA-Z0-9]{36}/',
                '/ghu_[a-zA-Z0-9]{36}/',
                '/xox[baprs]-[0-9a-zA-Z\\-]{10,}/',
                '/AKIA[0-9A-Z]{16}/',
            ),
        ),
        'dangerous_code' => array(
            'label'      => 'Dangerous Function Usage',
            'risk'       => 'high',
            'categories' => array( 'ransomware', 'defacement' ),
            'patterns'   => array(
                '/\\beval\\s*\\(\\s*\\$/',
                '/\\bassert\\s*\\(\\s*\\$/',
                '/\\bcreate_function\\s*\\(/',
                '/\\bbase64_decode\\s*\\(\\s*\\$(?:request|post|get|cookie|server)\\b/',
                '/\\bpreg_replace\\s*\\(\\s*\\/[^\\/]+\\/e\\b/',
            ),
        ),
        'insecure_network' => array(
            'label'      => 'Insecure Network Call',
            'risk'       => 'high',
            'categories' => array( 'data_leak', 'defacement' ),
            'patterns'   => array(
                '/\\bwp_remote_(?:get|post|request)\\s*\\(\\s*["\\\']http:\\/\\//i',
                '/\\bfile_get_contents\\s*\\(\\s*["\\\']http:\\/\\//i',
            ),
        ),
    );

    public function scan_directory( string $plugin_dir ): array {
        $findings   = array();
        $php_files  = $this->find_php_files( $plugin_dir, 3 );

        foreach ( $php_files as $file ) {
            $relative  = str_replace( $plugin_dir, '', $file );
            $content   = @file_get_contents( $file );
            if ( $content === false ) {
                continue;
            }

            $file_findings = $this->scan_content( $content, $relative );

            foreach ( $file_findings as $finding ) {
                if ( $this->is_in_vendor( $relative ) && $finding['type'] !== 'secrets' ) {
                    continue;
                }
                $findings[] = $finding;
            }
        }

        return $findings;
    }

    private function scan_content( string $content, string $relative_path ): array {
        $findings = array();
        foreach ( self::SCAN_PATTERNS as $type => $config ) {
            foreach ( $config['patterns'] as $pattern ) {
                if ( preg_match( $pattern, $content, $matches ) ) {
                    $match     = $matches[0];
                    $truncated = strlen( $match ) > 40 ? substr( $match, 0, 37 ) . '...' : $match;
                    $findings[] = array(
                        'type'        => $type,
                        'label'       => $config['label'],
                        'risk'        => $config['risk'],
                        'categories'  => $config['categories'],
                        'description' => sprintf(
                            '%s detected in %s (matched: %s)',
                            $config['label'],
                            $relative_path,
                            $truncated
                        ),
                        'file'        => $relative_path,
                        'match'       => $truncated,
                    );
                    break;
                }
            }
        }
        return $findings;
    }

    private function find_php_files( string $dir, int $max_depth ): array {
        $files   = array();
        $dir     = rtrim( $dir, '/' );
        $vendor  = $dir . '/vendor';

        $iterator = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator( $dir, RecursiveDirectoryIterator::SKIP_DOTS ),
            RecursiveIteratorIterator::SELF_FIRST
        );
        $iterator->setMaxDepth( $max_depth );

        foreach ( $iterator as $file ) {
            if ( $file->isFile() && $file->getExtension() === 'php' ) {
                $path = $file->getPathname();
                if ( strpos( $path, $vendor . '/' ) === 0 ) {
                    if ( $this->is_vendor_test_or_example( $path ) ) {
                        continue;
                    }
                }
                $files[] = $path;
            }
        }

        return $files;
    }

    private function is_in_vendor( string $relative ): bool {
        return strpos( $relative, 'vendor/' ) === 0;
    }

    private function is_vendor_test_or_example( string $path ): bool {
        $lower = strtolower( $path );
        return (
            strpos( $lower, '/test/' ) !== false ||
            strpos( $lower, '/tests/' ) !== false ||
            strpos( $lower, '/example/' ) !== false ||
            strpos( $lower, '/examples/' ) !== false ||
            strpos( $lower, '/docs/' ) !== false
        );
    }
}
