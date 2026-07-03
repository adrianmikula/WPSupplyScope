<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_JS_Scanner {

    private $findings = array();
    private $libraries = array();

    public function scan_plugin( string $plugin_dir, string $plugin_slug ): array {
        $this->findings       = array();
        $this->libraries      = array();
        $this->current_plugin = $plugin_slug;

        $this->detect_bundled_js_versions( $plugin_dir, $plugin_slug );
        $this->detect_script_modules( $plugin_dir, $plugin_slug );

        $this->query_osv_for_js();

        return $this->findings;
    }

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

                    $url_raw = count( $parts ) >= 2 ? $this->unquote( $parts[1] ) : null;

                    if ( $url_raw === null || empty( $url_raw ) ) {
                        continue;
                    }

                    if ( strpos( $url_raw, 'http://' ) !== 0 && strpos( $url_raw, 'https://' ) !== 0 && strpos( $url_raw, '//' ) !== 0 ) {
                        continue;
                    }

                    $library = $this->extract_library_from_url( $url_raw );
                    if ( $library === null ) {
                        $library = $handle;
                    }

                    $version = $this->extract_version_from_url( $url_raw );

                    $this->add_library( $library, $version, 'module', $relative, 'wp_enqueue_script_module' );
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

    private function unquote( string $s ): ?string {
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
        return $this->find_files_by_ext( $dir, array( 'js' ), $max_depth );
    }

    private function find_php_files( string $dir, int $max_depth = 3 ): array {
        return $this->find_files_by_ext( $dir, array( 'php' ), $max_depth );
    }

    private function find_files_by_ext( string $dir, array $exts, int $max_depth ): array {
        $files = array();
        if ( ! is_dir( $dir ) ) {
            return $files;
        }

        $dir    = rtrim( $dir, '/' );
        $vendor = $dir . '/vendor';

        try {
            $iterator = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator( $dir, RecursiveDirectoryIterator::SKIP_DOTS ),
                RecursiveIteratorIterator::SELF_FIRST
            );
            $iterator->setMaxDepth( $max_depth );

            foreach ( $iterator as $file ) {
                if ( ! $file->isFile() ) {
                    continue;
                }
                $path = $file->getPathname();
                if ( strpos( $path, $vendor . '/' ) === 0 ) {
                    continue;
                }
                $ext = $file->getExtension();
                foreach ( $exts as $e ) {
                    if ( $ext === $e ) {
                        $files[] = $path;
                        break;
                    }
                }
            }
        } catch ( Exception $e ) {
            return $files;
        }

        return $files;
    }
}
