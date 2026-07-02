<?php
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) exit;

delete_option( 'wpids_patch_log' );
delete_option( 'wpids_last_run' );
delete_option( 'wpids_available_patches' );
delete_option( 'wpids_source_findings' );
