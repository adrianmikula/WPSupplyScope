<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_Health_Check {

    const PROBES_OPTION    = 'wpids_health_probes';
    const MAX_PROBE_COUNT  = 10;
    const PROBE_TIMEOUT_S  = 5;

    public function run( $patch = null ) {
        $passed          = true;
        $failure_reason  = '';

        $http_ok = $this->check_http();
        if ( ! $http_ok ) {
            $passed          = false;
            $failure_reason  = 'http_homepage_fail';
        }

        if ( is_array( $patch ) && ! empty( $patch['probe'] ) ) {
            $probe_ok = $this->run_targeted_probe( $patch['probe'] );
            if ( ! $probe_ok ) {
                $passed          = false;
                $failure_reason  = $failure_reason ?: 'targeted_probe_fail';
            }
        } else {
            $probes_ok = $this->check_probes();
            if ( ! $probes_ok ) {
                $passed         = false;
                $failure_reason = $failure_reason ?: 'probe_fail';
            }
        }

        $php_log_ok = $this->check_php_error_log();
        if ( ! $php_log_ok ) {
            $passed         = false;
            $failure_reason = $failure_reason ?: 'php_error_log';
        }

        return array(
            'passed'         => $passed,
            'http'           => $http_ok,
            'php_log'        => $php_log_ok,
            'probes'         => $passed,
            'failure_reason' => $failure_reason,
        );
    }

    private function run_targeted_probe( array $probe ) {
        $type      = isset( $probe['type'] ) ? $probe['type'] : '';
        $path      = isset( $probe['path'] ) ? $probe['path'] : '';
        $action    = isset( $probe['action'] ) ? $probe['action'] : '';
        $function  = isset( $probe['function'] ) ? $probe['function'] : '';
        $arguments = isset( $probe['arguments'] ) && is_array( $probe['arguments'] ) ? $probe['arguments'] : array();
        $timeout   = isset( $probe['timeout_ms'] ) ? (int) $probe['timeout_ms'] / 1000 : self::PROBE_TIMEOUT_S;
        $expect    = isset( $probe['expect_response_contains'] ) ? $probe['expect_response_contains'] : '';

        if ( $type === 'function_call' && ! empty( $function ) && function_exists( $function ) ) {
            $start = microtime( true );
            try {
                $response = call_user_func_array( $function, array( $arguments ) );
            } catch ( Exception $e ) {
                return false;
            }
            $elapsed = ( microtime( true ) - $start ) * 1000;

            if ( is_wp_error( $response ) ) {
                return false;
            }

            if ( ! empty( $expect ) && is_string( $response ) && stripos( $response, $expect ) === false ) {
                return false;
            }

            return true;
        }

        if ( empty( $path ) && empty( $action ) ) {
            return true;
        }

        if ( ! empty( $path ) ) {
            $url = home_url( $path );
            $start   = microtime( true );
            $response = wp_remote_get( $url, array( 'timeout' => $timeout ) );
            $elapsed  = ( microtime( true ) - $start ) * 1000;

            if ( is_wp_error( $response ) ) {
                return false;
            }

            $code = wp_remote_retrieve_response_code( $response );
            if ( $code < 200 || $code >= 400 ) {
                return false;
            }

            if ( ! empty( $expect ) ) {
                $body = wp_remote_retrieve_body( $response );
                if ( stripos( $body, $expect ) === false ) {
                    return false;
                }
            }
        }

        return true;
    }

    private function check_http() {
        static $home_url;

        if ( ! isset( $home_url ) ) {
            $home_url = home_url( '/' );
        }

        $start    = microtime( true );
        $response = wp_remote_get( $home_url, array( 'timeout' => self::PROBE_TIMEOUT_S ) );
        $elapsed  = ( microtime( true ) - $start ) * 1000;

        if ( is_wp_error( $response ) ) {
            return false;
        }

        $code = wp_remote_retrieve_response_code( $response );

        if ( $code < 200 || $code >= 400 ) {
            return false;
        }

        return true;
    }

    private function check_probes() {
        $probes = $this->get_probes();

        if ( empty( $probes ) ) {
            return true;
        }

        $all_pass = true;

        foreach ( $probes as $probe ) {
            $url      = isset( $probe['url'] ) ? $probe['url'] : '';
            $expect   = isset( $probe['expect_contains'] ) ? $probe['expect_contains'] : '';

            if ( empty( $url ) ) {
                continue;
            }

            $start    = microtime( true );
            $response = wp_remote_get( $url, array( 'timeout' => self::PROBE_TIMEOUT_S ) );
            $elapsed  = ( microtime( true ) - $start ) * 1000;

            if ( is_wp_error( $response ) ) {
                $all_pass = false;
                continue;
            }

            $code = wp_remote_retrieve_response_code( $response );
            if ( $code < 200 || $code >= 400 ) {
                $all_pass = false;
                continue;
            }

            if ( ! empty( $expect ) ) {
                $body = wp_remote_retrieve_body( $response );
                if ( stripos( $body, $expect ) === false ) {
                    $all_pass = false;
                }
            }
        }

        return $all_pass;
    }

    private function check_php_error_log() {
        $log_file = ini_get( 'error_log' );
        if ( ! $log_file || ! file_exists( $log_file ) ) {
            return true;
        }

        $size = @filesize( $log_file );
        if ( $size === false || $size === 0 ) {
            return true;
        }

        $last_modified = @filemtime( $log_file );
        if ( $last_modified === false ) {
            return true;
        }

        return ( time() - $last_modified ) >= 300;
    }

    public function get_probes() {
        return get_option( self::PROBES_OPTION, array() );
    }

    public function refresh_probes() {
        $probes = array();
        $count  = 0;

        $page_ids = $this->discover_non_trivial_pages();
        if ( empty( $page_ids ) ) {
            update_option( self::PROBES_OPTION, array() );
            return array();
        }

        foreach ( $page_ids as $page_id ) {
            if ( $count >= self::MAX_PROBE_COUNT ) {
                break;
            }

            $url = get_permalink( $page_id );
            if ( ! $url ) {
                continue;
            }

            $probes[] = array(
                'url'             => $url,
                'expect_contains' => '',
                'page_id'         => $page_id,
            );

            $count++;
        }

        update_option( self::PROBES_OPTION, $probes );

        return $probes;
    }

    private function discover_non_trivial_pages() {
        $page_ids = array();
        $seen     = array();

        $post_types = array( 'page', 'product', 'wpforms' );

        $query = new WP_Query( array(
            'post_type'      => $post_types,
            'post_status'    => 'publish',
            'posts_per_page' => 20,
            'fields'         => 'ids',
        ) );

        if ( $query->have_posts() ) {
            foreach ( $query->posts as $post_id ) {
                if ( ! isset( $seen[ $post_id ] ) ) {
                    $seen[ $post_id ] = true;
                    $page_ids[]      = $post_id;
                }
            }
        }

        $post_types_b = array( 'shop_order', 'shop_coupon' );
        $query_b = new WP_Query( array(
            'post_type'      => $post_types_b,
            'post_status'    => 'publish',
            'posts_per_page' => 5,
            'fields'         => 'ids',
        ) );

        if ( $query_b->have_posts() ) {
            foreach ( $query_b->posts as $post_id ) {
                if ( ! isset( $seen[ $post_id ] ) ) {
                    $seen[ $post_id ] = true;
                    $page_ids[]      = $post_id;
                }
            }
        }

        return $page_ids;
    }
}
