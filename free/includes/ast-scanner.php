<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_AST_Scanner {

    private $scan_timeout = 60;
    private $max_depth = 3;

    const XSS_SINKS = array( 'echo', 'print', 'printf', '_e', 'wp_die' );
    const XSS_SANITIZERS = array(
        'esc_html', 'esc_attr', 'esc_url', 'esc_js', 'esc_textarea',
        'wp_kses', 'wp_kses_post', 'wp_kses_data',
        'sanitize_text_field', 'sanitize_textarea_field',
        'intval', 'absint', 'floatval', 'strval',
    );
    const SQL_SINKS = array( 'query', 'get_results', 'get_var', 'get_row', 'prepare' );
    const SQL_SANITIZERS = array( '$wpdb->prepare', 'intval', 'absint', 'sanitize_key', 'esc_sql' );
    const NONCE_FUNCTIONS = array( 'wp_verify_nonce', 'check_ajax_referer', 'check_admin_referer' );
    const CAP_FUNCTIONS = array( 'current_user_can', 'user_can', 'wp_validate_auth_cookie' );
    const SUPERGLOBALS = array( '$_GET', '$_POST', '$_REQUEST', '$_SERVER', '$_COOKIE', '$_FILES' );

    public function scan_plugin( string $plugin_dir, string $plugin_slug ): array {
        $findings = array();
        $php_files = $this->find_php_files( $plugin_dir );

        foreach ( $php_files as $file_path ) {
            $relative = str_replace( $plugin_dir, '', $file_path );
            if ( $this->is_in_vendor( $relative ) ) {
                continue;
            }

            $content = @file_get_contents( $file_path );
            if ( $content === false ) {
                continue;
            }

            $file_findings = $this->scan_file( $content, $relative );
            foreach ( $file_findings as &$f ) {
                $f['plugin'] = $plugin_slug;
                $f['source'] = true;
            }
            unset( $f );
            $findings = array_merge( $findings, $file_findings );
        }

        return $findings;
    }

    public function scan_file( string $content, string $relative_path ): array {
        $findings = array();
        $tokens = @token_get_all( $content );
        if ( empty( $tokens ) ) {
            return $findings;
        }

        $ajax_callbacks = $this->extract_ajax_callbacks( $tokens, $content );
        $nopriv_callbacks = $this->extract_nopriv_callbacks( $tokens, $content );

        $functions = $this->extract_functions( $tokens, $content );

        foreach ( $functions as $fn ) {
            $fn_findings = $this->analyze_function( $fn, $content, $relative_path, $ajax_callbacks, $nopriv_callbacks );
            $findings = array_merge( $findings, $fn_findings );
        }

        $file_findings = $this->scan_file_level( $tokens, $content, $relative_path, $nopriv_callbacks );
        $findings = array_merge( $findings, $file_findings );

        return $findings;
    }

    private function extract_ajax_callbacks( array $tokens, string $content ): array {
        $callbacks = array();
        preg_match_all( '/add_action\s*\(\s*[\'"]wp_ajax_(?:nopriv_)?([^\'"]+)[\'"]\s*,\s*[\'"]([^\'"]+)[\'"]/s', $content, $matches, PREG_SET_ORDER );
        foreach ( $matches as $m ) {
            $callbacks[] = $m[2];
        }
        return $callbacks;
    }

    private function extract_nopriv_callbacks( array $tokens, string $content ): array {
        $callbacks = array();
        preg_match_all( '/add_action\s*\(\s*[\'"]wp_ajax_nopriv_([^\'"]+)[\'"]\s*,\s*[\'"]([^\'"]+)[\'"]/s', $content, $matches, PREG_SET_ORDER );
        foreach ( $matches as $m ) {
            $callbacks[] = $m[2];
        }
        return $callbacks;
    }

    private function extract_functions( array $tokens, string $content ): array {
        $functions = array();
        $count = count( $tokens );
        $i = 0;

        while ( $i < $count ) {
            if ( ! is_array( $tokens[ $i ] ) ) {
                $i++;
                continue;
            }

            if ( $tokens[ $i ][0] === T_FUNCTION ) {
                $fn_start = $i;
                $brace_depth = 0;
                $start_line = $tokens[ $i ][2];
                $fn_name = '';
                $params = array();
                $j = $i + 1;

                while ( $j < $count && ! ( is_array( $tokens[ $j ] ) && $tokens[ $j ][0] === T_STRING ) ) {
                    $j++;
                }
                if ( $j < $count && is_array( $tokens[ $j ] ) ) {
                    $fn_name = $tokens[ $j ][1];
                }

                while ( $j < $count && $tokens[ $j ] !== '{' && $tokens[ $j ] !== '(' ) {
                    if ( is_array( $tokens[ $j ] ) && $tokens[ $j ][1] === '(' ) {
                        break;
                    }
                    $j++;
                }

                while ( $j < $count && $tokens[ $j ] !== '{' ) {
                    if ( $tokens[ $j ] === ')' || $tokens[ $j ] === '(' ) {
                        $j++;
                        continue;
                    }
                    $j++;
                }

                if ( $j >= $count || $tokens[ $j ] !== '{' ) {
                    $i++;
                    continue;
                }

                $brace_start = $j;
                $brace_depth = 1;
                $k = $j + 1;
                $max_k = min( $j + 50000, $count );

                while ( $k < $max_k && $brace_depth > 0 ) {
                    if ( $tokens[ $k ] === '{' ) {
                        $brace_depth++;
                    } elseif ( $tokens[ $k ] === '}' ) {
                        $brace_depth--;
                    }
                    $k++;
                }

                $end_line = 0;
                if ( $k > 0 && $k <= $count ) {
                    $end_pos = $k - 1;
                    if ( is_array( $tokens[ $end_pos ] ) ) {
                        $end_line = $tokens[ $end_pos ][2];
                    }
                }

                $fn_tokens = array_slice( $tokens, $brace_start, $k - $brace_start );

                $functions[] = array(
                    'name'       => $fn_name,
                    'start_line' => $start_line,
                    'end_line'   => $end_line,
                    'tokens'     => $fn_tokens,
                    'start_idx'  => $brace_start,
                    'end_idx'    => $k,
                );

                $i = $k;
            } else {
                $i++;
            }
        }

        return $functions;
    }

    private function analyze_function( array $fn, string $content, string $relative_path, array $ajax_callbacks = array(), array $nopriv_callbacks = array() ): array {
        $findings = array();
        $fn_tokens = $fn['tokens'];
        $fn_start = $fn['start_line'];
        $fn_name = $fn['name'];

        $uses_superglobal = $this->function_uses_superglobal( $fn_tokens );
        $calls_echo = $this->function_calls_echo( $fn_tokens );
        $calls_sanitizer = $this->function_calls_sanitizer( $fn_tokens );
        $calls_wpdb_query = $this->function_calls_wpdb_query( $fn_tokens );
        $calls_wpdb_prepare = $this->function_calls_wpdb_prepare( $fn_tokens );
        $calls_nonce = $this->function_calls_nonce( $fn_tokens );
        $calls_cap_check = $this->function_calls_cap_check( $fn_tokens );
        $calls_login_check = $this->function_calls_login_check( $fn_tokens );
        $is_ajax_handler = $fn_name && in_array( $fn_name, $ajax_callbacks, true );
        $is_nopriv_handler = $fn_name && in_array( $fn_name, $nopriv_callbacks, true );
        $is_admin_ajax = $is_ajax_handler || $is_nopriv_handler;

        if ( $uses_superglobal && $calls_echo && ! $calls_sanitizer ) {
            $findings[] = $this->make_finding(
                'xss',
                'Reflected XSS',
                $relative_path,
                $fn_start,
                'high',
                array( 'defacement', 'account_access' ),
                sprintf(
                    'Potential XSS in %s(): user input reaches output without sanitization',
                    $fn['name'] ?: '(anonymous)'
                ),
                '$_GET/$_POST/$_REQUEST reaches echo/print without esc_html()/esc_attr()/wp_kses()'
            );
        }

        if ( $calls_wpdb_query && ! $calls_wpdb_prepare && $uses_superglobal ) {
            $findings[] = $this->make_finding(
                'sqli',
                'SQL Injection',
                $relative_path,
                $fn_start,
                'critical',
                array( 'ransomware', 'data_leak' ),
                sprintf(
                    'Potential SQLi in %s(): $wpdb->query() called without $wpdb->prepare()',
                    $fn['name'] ?: '(anonymous)'
                ),
                '$wpdb->query()/get_results() called with user-supplied input without $wpdb->prepare()'
            );
        }

        if ( $is_ajax_handler && ! $calls_nonce ) {
            $risk = $calls_cap_check ? 'medium' : 'high';
            $findings[] = $this->make_finding(
                'csrf',
                'Missing CSRF Protection',
                $relative_path,
                $fn_start,
                $risk,
                array( 'defacement', 'account_access' ),
                sprintf(
                    'Potential CSRF in AJAX handler %s(): no nonce verification',
                    $fn['name'] ?: '(anonymous)'
                ),
                'AJAX handler missing wp_verify_nonce()/check_ajax_referer()/check_admin_referer()'
            );
        }

        if ( $is_ajax_handler && ! $calls_cap_check ) {
            $findings[] = $this->make_finding(
                'auth_missing',
                'Missing Authorization Check',
                $relative_path,
                $fn_start,
                'high',
                array( 'account_access' ),
                sprintf(
                    'Potential privilege escalation in AJAX handler %s(): no capability check',
                    $fn['name'] ?: '(anonymous)'
                ),
                'AJAX handler missing current_user_can()/user_can() capability check'
            );
        }

        if ( $is_admin_ajax && ! $calls_nonce ) {
            $findings[] = $this->make_finding(
                'csrf',
                'Missing CSRF Protection (wp_ajax)',
                $relative_path,
                $fn_start,
                'high',
                array( 'defacement', 'account_access' ),
                sprintf(
                    'Potential CSRF in registered AJAX action (no nonce in handler %s)',
                    $fn['name'] ?: '(anonymous)'
                ),
                'wp_ajax_* registered callback missing nonce verification'
            );
        }

        if ( $is_nopriv_handler && ! $calls_login_check ) {
            $findings[] = $this->make_finding(
                'auth_bypass',
                'Authentication Bypass',
                $relative_path,
                $fn_start,
                'critical',
                array( 'account_access' ),
                sprintf(
                    'Potential auth bypass in nopriv AJAX handler %s(): no user login check',
                    $fn['name'] ?: '(anonymous)'
                ),
                'wp_ajax_nopriv_* handler without is_user_logged_in() check could allow unauthenticated access'
            );
        }

        return $findings;
    }

    private function scan_file_level( array $tokens, string $content, string $relative_path, array $nopriv_callbacks = array() ): array {
        return array();
    }

    private function function_uses_superglobal( array $tokens ): bool {
        foreach ( $tokens as $t ) {
            if ( is_array( $t ) && in_array( $t[1], self::SUPERGLOBALS, true ) ) {
                return true;
            }
        }
        return false;
    }

    private function function_calls_echo( array $tokens ): bool {
        foreach ( $tokens as $t ) {
            if ( $t === 'echo' || $t === 'print' ) {
                return true;
            }
            if ( is_array( $t ) && $t[0] === T_STRING && in_array( $t[1], self::XSS_SINKS, true ) ) {
                return true;
            }
            if ( is_array( $t ) && $t[0] === T_ECHO ) {
                return true;
            }
            if ( is_array( $t ) && $t[0] === T_PRINT ) {
                return true;
            }
        }
        return false;
    }

    private function function_calls_sanitizer( array $tokens ): bool {
        foreach ( $tokens as $t ) {
            if ( is_array( $t ) && $t[0] === T_STRING && in_array( $t[1], self::XSS_SANITIZERS, true ) ) {
                return true;
            }
        }
        return false;
    }

    private function function_calls_wpdb_query( array $tokens ): bool {
        $count = count( $tokens );
        for ( $i = 0; $i < $count; $i++ ) {
            if ( is_array( $tokens[ $i ] ) && $tokens[ $i ][0] === T_STRING && in_array( $tokens[ $i ][1], self::SQL_SINKS, true ) ) {
                $method_call = false;
                for ( $j = $i - 1; $j >= max( 0, $i - 5 ); $j-- ) {
                    if ( $tokens[ $j ] === '->' || ( is_array( $tokens[ $j ] ) && $tokens[ $j ][0] === T_OBJECT_OPERATOR ) ) {
                        $method_call = true;
                        break;
                    }
                }
                if ( $method_call ) {
                    return true;
                }
            }
        }
        return false;
    }

    private function function_calls_wpdb_prepare( array $tokens ): bool {
        $count = count( $tokens );
        for ( $i = 0; $i < $count; $i++ ) {
            if ( is_array( $tokens[ $i ] ) && $tokens[ $i ][0] === T_STRING && $tokens[ $i ][1] === 'prepare' ) {
                for ( $j = $i - 1; $j >= max( 0, $i - 5 ); $j-- ) {
                    if ( $tokens[ $j ] === '->' || ( is_array( $tokens[ $j ] ) && $tokens[ $j ][0] === T_OBJECT_OPERATOR ) ) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private function function_calls_nonce( array $tokens ): bool {
        foreach ( $tokens as $t ) {
            if ( is_array( $t ) && $t[0] === T_STRING && in_array( $t[1], self::NONCE_FUNCTIONS, true ) ) {
                return true;
            }
        }
        return false;
    }

    private function function_calls_cap_check( array $tokens ): bool {
        foreach ( $tokens as $t ) {
            if ( is_array( $t ) && $t[0] === T_STRING && in_array( $t[1], self::CAP_FUNCTIONS, true ) ) {
                return true;
            }
        }
        return false;
    }

    private function function_calls_login_check( array $tokens ): bool {
        foreach ( $tokens as $t ) {
            if ( is_array( $t ) && $t[0] === T_STRING && in_array( $t[1], array( 'is_user_logged_in', 'current_user_can' ), true ) ) {
                return true;
            }
        }
        return false;
    }

    private function is_in_vendor( string $relative ): bool {
        return strpos( $relative, 'vendor/' ) === 0;
    }

    private function find_php_files( string $dir ): array {
        $files = array();
        $dir = rtrim( $dir, '/' );
        $vendor = $dir . '/vendor';

        try {
            $iterator = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator( $dir, RecursiveDirectoryIterator::SKIP_DOTS ),
                RecursiveIteratorIterator::SELF_FIRST
            );
            $iterator->setMaxDepth( $this->max_depth );

            foreach ( $iterator as $file ) {
                if ( $file->isFile() && $file->getExtension() === 'php' ) {
                    $path = $file->getPathname();
                    if ( strpos( $path, $vendor . '/' ) === 0 ) {
                        continue;
                    }
                    $files[] = $path;
                }
            }
        } catch ( Exception $e ) {
            return $files;
        }

        return $files;
    }

    private function make_finding(
        string $type,
        string $label,
        string $file,
        int $line,
        string $risk,
        array $categories,
        string $description,
        string $remediation
    ): array {
        return array(
            'type'         => 'ast_' . $type,
            'ast_category' => $type,
            'label'        => $label,
            'file'         => $file,
            'line'         => $line,
            'risk'         => $risk,
            'categories'   => $categories,
            'description'  => $description,
            'remediation'  => $remediation,
            'source'       => true,
            'ast'          => true,
        );
    }
}
