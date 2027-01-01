<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * CMSS_JS_Scanner class.
 *
 * @since 1.0.0
 */
class CMSS_JS_Scanner {

    const JS_SECURITY_PATTERNS = array(
        'js_exposed_llm_key' => array(
            'label'      => 'Exposed LLM / API Key in Client JS',
            'risk'       => 'critical',
            'severity'   => 'critical',
            'categories' => array( 'account_access', 'data_leak', 'financial_theft' ),
            'patterns'   => array(
                '/sk-proj-[a-zA-Z0-9\\-_]{20,}/',
                '/sk-ant-[a-zA-Z0-9\\-_]{20,}/',
                '/AIzaSy[0-9A-Za-z\\-_]{33}/',
            ),
        ),
        'js_admin_conditioned_payload' => array(
            'label'      => 'Admin-Conditioned / Sandbox-Evasion JS Payload',
            'risk'       => 'high',
            'severity'   => 'high',
            'categories' => array( 'ransomware', 'data_leak', 'defacement' ),
            'patterns'   => array(
                '/navigator\\.webdriver\\b/',
                '/wordpress_logged_in_[\\s\\S]{0,200}?(?:createElement|eval\\s*\\(|atob\\s*\\(|fetch\\s*\\()/i',
            ),
        ),
        'js_exposed_vector_memory_surface' => array(
            'label'      => 'Exposed Vector DB / Model Artifact / Agent Memory Surface',
            'risk'       => 'future',
            'severity'   => 'future',
            'categories' => array( 'data_leak', 'account_access', 'ransomware' ),
            'patterns'   => array(
                '/\\b(?:pinecone|qdrant|weaviate|chroma|milvus|pgvector|mem0|zep)[a-z0-9.-]*\\.(?:com|ai|dev|io|net|cloud)\\b/i',
                '/["\'`][^"\'`\\\\]*(?:qdrant|chroma|weaviate|milvus|pgvector|pinecone|ollama|mem0|zep)[^"\'`\\\\]*["\'`]/i',
                '/["\'`][^"\'`\\\\]*\\/(?:collections|v1\\/schema|api\\/tags|api\\/generate|qdrant|chroma|ollama)[^"\'`\\\\]*["\'`]/i',
                '/\\b(?:PINECONE|QDRANT|WEAVIATE|CHROMA|MILVUS|MEM0|ZEP)[A-Z0-9_]*_?(?:API_?)?KEY\\b/',
                '/["\'`][^"\'`\\\\]*\\.(?:gguf|safetensors?|pth?|pkl|pickle)["\'`]/i',
            ),
        ),
    );

    private $findings = array();
    private $libraries = array();

    /**
     * @since 1.0.0
     */
    public function scan_plugin( string $plugin_dir, string $plugin_slug ): array {
        $this->findings       = array();
        $this->libraries      = array();
        $this->current_plugin = $plugin_slug;

        $this->detect_bundled_js_versions( $plugin_dir, $plugin_slug );
        $this->detect_script_modules( $plugin_dir, $plugin_slug );

        $this->query_osv_for_js();

        return $this->findings;
    }

    /**
     * @since 1.0.0
     */
    public function get_libraries(): array {
        return $this->libraries;
    }

    private function detect_bundled_js_versions( string $dir, string $slug ) {
        $js_files = $this->find_js_files( $dir, 5 );

        foreach ( $js_files as $file ) {
            $content = file_get_contents( $file );
            if ( $content === false ) {
                continue;
            }

            $relative = ltrim( str_replace( $dir, '', $file ), '/' );

            if ( preg_match( '/\/\*!\s*([a-zA-Z0-9_\-\.\s]+?)\s+v?(\d+\.\d+\.\d+(?:-[a-zA-Z0-9.]+)?)\s*\*\//', $content, $m ) ) {
                $name    = trim( $m[1] );
                $version = $m[2];
                $this->add_library( $name, $version, 'bundled', $relative, 'version_header' );
            }

            $this->scan_js_security_patterns( $content, $relative );

            if ( preg_match( '/\/\/#\s+sourceMappingURL=(.+\.map)\s*$/', $content, $m ) ) {
                $map_file = trim( $m[1] );
                $map_name = basename( $map_file );
                $map_name = preg_replace( '/\.map$/', '', $map_name );

                $name    = $map_name;
                $version = '';

                if ( preg_match( '/^(.+?)[\-\.]v?(\d+\.\d+\.\d+(?:-[a-zA-Z0-9.]+)?)/', $map_name, $vm ) ) {
                    $name    = $vm[1];
                    $version = $vm[2];
                }

                if ( empty( $version ) ) {
                    continue;
                }

                $this->add_library( $name, $version, 'bundled', $relative, 'source_map' );
            }
        }
    }

    private function scan_js_security_patterns( string $content, string $relative ): void {
        foreach ( self::JS_SECURITY_PATTERNS as $type => $config ) {
            foreach ( $config['patterns'] as $pattern ) {
                if ( preg_match( $pattern, $content, $matches ) ) {
                    $match     = $matches[0];
                    $truncated = strlen( $match ) > 40 ? substr( $match, 0, 37 ) . '...' : $match;
                    $dup_key   = $type . '|' . $relative;
                    if ( ! isset( $this->findings[ $dup_key ] ) ) {
                        $this->findings[ $dup_key ] = array(
                            'type'        => $type,
                            'label'       => $config['label'],
                            'risk'        => $config['risk'],
                            'categories'  => $config['categories'],
                            'description' => sprintf(
                                '%s detected in %s (matched: %s)',
                                $config['label'],
                                $relative,
                                $truncated
                            ),
                            'file'        => $relative,
                            'library'     => basename( $relative ),
                            'version'     => '',
                            'cve_id'      => '',
                            'severity'    => $config['severity'],
                            'source'      => 'bundled',
                            'detected'    => 'js_security_pattern',
                            'plugin'      => $this->current_plugin,
                            'match'       => $truncated,
                        );
                    }
                    break;
                }
            }
        }
    }

    private function detect_script_modules( string $dir, string $slug ) {
        $php_files = $this->find_php_files( $dir, 3 );

        foreach ( $php_files as $file ) {
            $content = file_get_contents( $file );
            if ( $content === false ) {
                continue;
            }

            $relative = ltrim( str_replace( $dir, '', $file ), '/' );

            $patterns = array(
                '/wp_enqueue_script_module\s*\(/i',
                '/wp_register_script_module\s*\(/i',
                '/wp_enqueue_script\s*\(/i',
                '/wp_register_script\s*\(/i',
            );

            foreach ( $patterns as $pattern ) {
                if ( ! preg_match_all( $pattern, $content, $matches, PREG_OFFSET_CAPTURE ) ) {
                    continue;
                }

                foreach ( $matches[0] as $match ) {
                    $offset = $match[1];
                    $paren  = strpos( $content, '(', $offset );
                    if ( $paren === false ) {
                        continue;
                    }

                    $args = $this->extract_parenthesized( $content, $paren );
                    if ( $args === null ) {
                        continue;
                    }

                    $parts = $this->split_args( $args );
                    if ( count( $parts ) < 1 ) {
                        continue;
                    }

                    $handle = $this->unquote( $parts[0] );
                    if ( $handle === null ) {
                        continue;
                    }

                    // Determine if this is a script module or regular script
                    $is_module = stripos( $match[0], 'script_module' ) !== false;

                    // Get the URL/source argument (2nd argument)
                    $url_raw = count( $parts ) >= 2 ? trim( $parts[1] ) : null;
                    // Try to unquote if it's a string literal
                    $url_unquoted = $this->unquote( $url_raw );
                    if ( $url_unquoted !== null ) {
                        $url_raw = $url_unquoted;
                    }

                    $version_arg = count( $parts ) >= 4 ? $this->unquote( $parts[3] ) : null;

                    // Extract file path from plugins_url() or similar WordPress URL functions
                    $file_path = $url_raw;
                    // Check if the argument is a function call like plugins_url('file.js', __FILE__)
                    // Since split_args splits by commas, we might only have the first part: plugins_url('file.js'
                    if ( $url_raw && preg_match( '/plugins_url\s*\(\s*[\'"]([^\'"]+)[\'"]/', $url_raw, $m ) ) {
                        $file_path = $m[1];
                    } elseif ( $url_raw && preg_match( '/get_template_directory_uri/', $url_raw ) ) {
                        // For theme URLs, we can't easily resolve without the theme path, skip
                        $file_path = null;
                    }

                    // If we have multiple parts after splitting, it might be a function call split by commas
                    // Try to reconstruct the full function call from parts[1] and parts[2]
                    if ( $file_path === $url_raw && count( $parts ) >= 3 && strpos( $parts[1], 'plugins_url' ) !== false ) {
                        $full_call = trim( $parts[1] ) . ',' . trim( $parts[2] );
                        if ( preg_match( '/plugins_url\s*\(\s*[\'"]([^\'"]+)[\'"]\s*,\s*__FILE__\s*\)/', $full_call, $m ) ) {
                            $file_path = $m[1];
                        }
                    }

                    // For script modules, require external URL
                    if ( $is_module ) {
                        if ( $url_raw === null || empty( $url_raw ) ) {
                            continue;
                        }
                        if ( strpos( $url_raw, 'http://' ) !== 0 && strpos( $url_raw, 'https://' ) !== 0 && strpos( $url_raw, '//' ) !== 0 ) {
                            continue;
                        }
                    }

                    $library = null;
                    $version = '';

                    // Try to extract from URL if it's external
                    if ( $url_raw && ( strpos( $url_raw, 'http://' ) === 0 || strpos( $url_raw, 'https://' ) === 0 || strpos( $url_raw, '//' ) === 0 ) ) {
                        $library = $this->extract_library_from_url( $url_raw );
                        $version = $this->extract_version_from_url( $url_raw );
                    }

                    // If no library from URL, use handle
                    if ( $library === null ) {
                        $library = $handle;
                    }

                    // If version argument provided and not false/empty, use it
                    if ( $version_arg !== null && $version_arg !== '' && $version_arg !== 'false' && preg_match( '/^[0-9][0-9a-zA-Z._-]*$/', $version_arg ) ) {
                        $version = $version_arg;
                    }

                    // For local files (or WordPress URLs pointing to local files), try to extract version from the bundled JS file
                    $is_local = $file_path && ! empty( $file_path ) && strpos( $file_path, 'http://' ) !== 0 && strpos( $file_path, 'https://' ) !== 0 && strpos( $file_path, '//' ) !== 0;

                    if ( $is_local ) {
                        // Resolve local file path
                        $local_file = $this->resolve_local_file_path( $dir, $file_path, $relative );
                        if ( $local_file && file_exists( $local_file ) ) {
                            $bundled_version = $this->extract_version_from_js_file( $local_file );
                            if ( $bundled_version ) {
                                $version = $bundled_version;
                            }
                        }
                    }

                    // Skip if no version found (unless it's a script module which we already validated)
                    if ( empty( $version ) && ! $is_module ) {
                        continue;
                    }

                    $source = $is_module ? 'module' : 'bundled';
                    $detected = $is_module ? 'wp_enqueue_script_module' : 'wp_enqueue_script';

                    $this->add_library( $library, $version, $source, $relative, $detected );
                }
            }
        }
    }

    private function add_library( string $name, string $version, string $source, string $file, string $detected ) {
        $name = preg_replace( '/[^a-zA-Z0-9_\.\-@\/]/', '', $name );
        $name = trim( $name, ' .-' );
        if ( empty( $name ) ) {
            return;
        }

        $version = preg_replace( '/^v/', '', $version );

        $key = $name . '@' . $version . '|' . $file;
        if ( isset( $this->libraries[ $key ] ) ) {
            return;
        }
        $this->libraries[ $key ] = array(
            'name'     => $name,
            'version'  => $version,
            'source'   => $source,
            'plugin'   => $this->current_plugin,
            'file'     => $file,
            'detected' => $detected,
        );
    }

    private $current_plugin = '';

    private function query_osv_for_js() {
        if ( empty( $this->libraries ) ) {
            return;
        }

        $queries        = array();
        $seen           = array();
        $lib_by_version = array();

        foreach ( $this->libraries as $key => $lib ) {
            $name    = $lib['name'];
            $version = $lib['version'];

            if ( empty( $version ) ) {
                continue;
            }

            $qkey = $name . '@' . $version;
            if ( isset( $seen[ $qkey ] ) ) {
                continue;
            }
            $seen[ $qkey ] = true;

            $queries[] = array(
                'package' => array(
                    'name'      => $name,
                    'ecosystem' => 'npm',
                ),
                'version' => $version,
            );
            $lib_by_version[ $qkey ] = $key;
        }

        if ( empty( $queries ) ) {
            return;
        }

        $batches = array_chunk( $queries, 100 );
        foreach ( $batches as $batch ) {
            $response = wp_remote_post( 'https://api.osv.dev/v1/querybatch', array(
                'headers' => array( 'Content-Type' => 'application/json' ),
                'body'    => wp_json_encode( array( 'queries' => $batch ) ),
                'timeout' => 30,
            ) );

            if ( is_wp_error( $response ) ) {
                continue;
            }

            $code = wp_remote_retrieve_response_code( $response );
            if ( $code < 200 || $code >= 300 ) {
                continue;
            }

            $body = json_decode( wp_remote_retrieve_body( $response ), true );
            if ( json_last_error() !== JSON_ERROR_NONE || ! isset( $body['results'] ) ) {
                continue;
            }

            foreach ( $body['results'] as $i => $result ) {
                if ( ! isset( $result['vulns'] ) || ! isset( $batch[ $i ] ) ) {
                    continue;
                }

                $lib_name    = $batch[ $i ]['package']['name'];
                $version     = $batch[ $i ]['version'];
                $qkey        = $lib_name . '@' . $version;
                $library_key = isset( $lib_by_version[ $qkey ] ) ? $lib_by_version[ $qkey ] : null;
                $lib_info    = $library_key !== null && isset( $this->libraries[ $library_key ] )
                    ? $this->libraries[ $library_key ]
                    : null;

                foreach ( $result['vulns'] as $vuln ) {
                    $cve = '';
                    if ( ! empty( $vuln['id'] ) && strpos( $vuln['id'], 'CVE-' ) === 0 ) {
                        $cve = $vuln['id'];
                    } elseif ( ! empty( $vuln['aliases'] ) ) {
                        foreach ( $vuln['aliases'] as $alias ) {
                            if ( strpos( $alias, 'CVE-' ) === 0 ) {
                                $cve = $alias;
                                break;
                            }
                        }
                    }

                    $severity = 'medium';
                    if ( isset( $vuln['database_specific']['severity'] ) ) {
                        $s = strtolower( $vuln['database_specific']['severity'] );
                        if ( in_array( $s, array( 'critical', 'high', 'medium', 'low' ), true ) ) {
                            $severity = $s;
                        }
                    }

                    $description = '';
                    if ( ! empty( $vuln['summary'] ) ) {
                        $description = $vuln['summary'];
                    } elseif ( ! empty( $vuln['details'] ) ) {
                        $description = substr( $vuln['details'], 0, 200 );
                    }

                    $risk_map = array(
                        'critical' => 'critical',
                        'high'     => 'high',
                        'medium'   => 'medium',
                        'low'      => 'low',
                    );
                    $risk = isset( $risk_map[ $severity ] ) ? $risk_map[ $severity ] : 'medium';

                    $finding = array(
                        'type'        => 'js_vulnerability',
                        'label'       => sprintf( 'JS library vulnerability: %s', $lib_name ),
                        'risk'        => $risk,
                        'categories'  => array( 'supply_chain' ),
                        'description' => $cve ? sprintf( '%s: %s', $cve, $description ) : $description,
                        'file'        => $lib_info ? $lib_info['file'] : '',
                        'library'     => $lib_name,
                        'version'     => $version,
                        'cve_id'      => $cve,
                        'severity'    => $severity,
                        'source'      => $lib_info ? $lib_info['source'] : '',
                        'detected'    => $lib_info ? $lib_info['detected'] : '',
                        'plugin'      => $lib_info ? $lib_info['plugin'] : '',
                        'match'       => $lib_name . ' ' . $version,
                    );

                    $dup_key = $lib_name . '|' . $cve;
                    if ( ! isset( $this->findings[ $dup_key ] ) ) {
                        $this->findings[ $dup_key ] = $finding;
                    }
                }
            }
        }
    }

    private function extract_library_from_url( string $url ): ?string {
        $patterns = array(
            '/cdn\.jsdelivr\.net\/npm\/([^@\/\s]+)/i',
            '/unpkg\.com\/([^@\/\s]+)/i',
            '/cdnjs\.cloudflare\.com\/ajax\/libs\/([a-zA-Z0-9_\-\.]+)/i',
            '/code\.jquery\.com\/jquery[-\.]/i',
            '/ajax\.googleapis\.com\/ajax\/libs\/([a-zA-Z0-9_\-\.]+)/i',
        );

        foreach ( $patterns as $pattern ) {
            if ( preg_match( $pattern, $url, $m ) ) {
                $name = isset( $m[1] ) ? $m[1] : 'jquery';
                return strtolower( $name );
            }
        }

        return null;
    }

    private function extract_version_from_url( string $url ): string {
        if ( preg_match( '/@(\d+\.\d+\.\d+(?:-[a-zA-Z0-9.]+)?)/', $url, $m ) ) {
            return $m[1];
        }
        if ( preg_match( '/(\d+\.\d+\.\d+(?:-[a-zA-Z0-9.]+)?)\//', $url, $m ) ) {
            return $m[1];
        }
        if ( preg_match( '/jquery[-\.](\d+\.\d+\.\d+)/i', $url, $m ) ) {
            return $m[1];
        }
        return '';
    }

    private function resolve_local_file_path( string $plugin_dir, string $src, string $php_file_relative ): ?string {
        // Handle plugins_url() calls - the src is relative to the plugin
        // Remove query strings
        $src = preg_replace( '/\?.*$/', '', $src );

        // If src starts with '/', it's relative to the plugin root
        if ( strpos( $src, '/' ) === 0 ) {
            return $plugin_dir . $src;
        }

        // If src is relative, resolve it relative to the PHP file's directory
        $php_dir = dirname( $plugin_dir . '/' . $php_file_relative );
        $resolved = $php_dir . '/' . $src;

        // Normalize path
        $resolved = realpath( $resolved );
        if ( $resolved === false ) {
            return null;
        }

        // Ensure the resolved path is within the plugin directory
        $plugin_dir_real = realpath( $plugin_dir );
        if ( strpos( $resolved, $plugin_dir_real ) !== 0 ) {
            return null;
        }

        return $resolved;
    }

    private function extract_version_from_js_file( string $file_path ): ?string {
        $content = file_get_contents( $file_path );
        if ( $content === false ) {
            return null;
        }

        // Try version header pattern
        if ( preg_match( '/\/\*!\s*([a-zA-Z0-9_\-\.\s]+?)\s+v?(\d+\.\d+\.\d+(?:-[a-zA-Z0-9.]+)?)\s*\*\//', $content, $m ) ) {
            return $m[2];
        }

        // Try source map pattern
        if ( preg_match( '/\/\/#\s+sourceMappingURL=(.+\.map)\s*$/', $content, $m ) ) {
            $map_name = basename( $m[1] );
            $map_name = preg_replace( '/\.map$/', '', $map_name );
            if ( preg_match( '/^(.+?)[\-\.]v?(\d+\.\d+\.\d+(?:-[a-zA-Z0-9.]+)?)/', $map_name, $vm ) ) {
                return $vm[2];
            }
        }

        return null;
    }

    private function extract_parenthesized( string $content, int $open_pos ): ?string {
        $depth = 0;
        $start = false;
        $result = '';

        for ( $i = $open_pos; $i < strlen( $content ); $i++ ) {
            $ch = $content[ $i ];
            if ( $ch === '(' ) {
                if ( ! $start ) {
                    $start = true;
                }
                $depth++;
            } elseif ( $ch === ')' ) {
                $depth--;
                if ( $depth === 0 ) {
                    break;
                }
            }
            if ( $start ) {
                $result .= $ch;
            }
        }

        if ( $depth !== 0 ) {
            return null;
        }

        $result = trim( $result );
        $result = trim( $result, '()' );
        return $result;
    }

    private function split_args( string $args ): array {
        $parts   = array();
        $current = '';
        $depth   = 0;
        $in_str  = false;
        $quote   = '';

        for ( $i = 0; $i < strlen( $args ); $i++ ) {
            $ch = $args[ $i ];

            if ( $in_str ) {
                $current .= $ch;
                if ( $ch === '\\' && $i + 1 < strlen( $args ) ) {
                    $i++;
                    $current .= $args[ $i ];
                } elseif ( $ch === $quote ) {
                    $in_str = false;
                }
                continue;
            }

            if ( $ch === '"' || $ch === "'" ) {
                $in_str  = true;
                $quote   = $ch;
                $current .= $ch;
                continue;
            }

            if ( $ch === ',' && $depth === 0 ) {
                $parts[] = trim( $current );
                $current = '';
                continue;
            }

            if ( $ch === '(' || $ch === '[' || $ch === '{' ) {
                $depth++;
            } elseif ( $ch === ')' || $ch === ']' || $ch === '}' ) {
                $depth--;
            }

            $current .= $ch;
        }

        if ( trim( $current ) !== '' ) {
            $parts[] = trim( $current );
        }

        return $parts;
    }

    private function unquote( ?string $s ): ?string {
        $s = trim( $s );
        if ( strlen( $s ) < 2 ) {
            return null;
        }
        $first = $s[0];
        $last  = $s[ strlen( $s ) - 1 ];
        if ( ( $first === '"' || $first === "'" ) && $first === $last ) {
            return substr( $s, 1, -1 );
        }
        return null;
    }

    private function find_js_files( string $dir, int $max_depth = 5 ): array {
        return cmss_find_files( $dir, $max_depth, array( 'js' ), true );
    }

    private function find_php_files( string $dir, int $max_depth = 3 ): array {
        return cmss_find_files( $dir, $max_depth, array( 'php' ), true );
    }

    private function find_files_by_ext( string $dir, array $exts, int $max_depth ): array {
        return cmss_find_files( $dir, $max_depth, $exts, true );
    }
}
