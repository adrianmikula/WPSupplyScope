<?php
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) exit;

delete_option( 'wpids_patch_log' );
delete_option( 'wpids_rollback_store' );
delete_option( 'wpids_last_run' );
