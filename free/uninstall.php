<?php
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) exit;

delete_option( 'cmss_patch_log' );
delete_option( 'cmss_last_run' );
delete_option( 'cmss_available_patches' );
delete_option( 'cmss_source_findings' );
