<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_Schedule {

    public function should_apply( $patch ) {
        $window_start = get_option( 'wpids_patch_window_start', '08:00' );
        $window_end   = get_option( 'wpids_patch_window_end', '18:00' );

        if ( ! $this->is_within_window( $window_start, $window_end ) ) {
            return false;
        }

        return true;
    }

    private function is_within_window( $start, $end ) {
        $now = current_time( 'H:i' );
        return $now >= $start && $now <= $end;
    }
}
