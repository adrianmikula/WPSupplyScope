( function( $ ) {
    'use strict';

    $( function() {
        var currentView = wpidsL10n.currentView || 'technical';

        function switchView( view ) {
            $( '.wpids-view-panel' ).addClass( 'hidden' );
            $( '#wpids-view-' + view ).removeClass( 'hidden' );
            $( '.nav-tab' ).removeClass( 'nav-tab-active' );
            $( '.nav-tab[data-view="' + view + '"]' ).addClass( 'nav-tab-active' );
            currentView = view;

            $.post( ajaxurl, {
                action: 'wpids_set_view',
                view: view,
                _wpnonce: wpidsL10n.nonce
            } );
        }

        $( document ).on( 'click', '.wpids-view-tabs .nav-tab', function( e ) {
            e.preventDefault();
            var view = $( this ).data( 'view' );
            if ( view !== currentView ) {
                switchView( view );
            }
        } );

        $( document ).on( 'click', '.wpids-scan-now', function( e ) {
            e.preventDefault();
            var button = $( this );
            var spinner = $( '.wpids-scan-spinner' );
            var progress = $( '.wpids-scan-progress' );

            button.prop( 'disabled', true );
            spinner.show();
            progress.text( '' ).show();

            var pollTimer;

            function pollStatus() {
                $.post( ajaxurl, {
                    action: 'wpids_scan_status',
                    _wpnonce: wpidsL10n.statusNonce
                } ).done( function( response ) {
                    if ( ! response.success ) {
                        return;
                    }

                    var data = response.data || {};
                    var status = data.status;
                    var message = data.message || '';

                    if ( status === 'running' && message ) {
                        progress.text( message );
                    } else if ( status === 'complete' ) {
                        progress.hide();
                        spinner.hide();
                        clearInterval( pollTimer );
                        location.reload();
                    } else if ( status === 'idle' ) {
                        clearInterval( pollTimer );
                        spinner.hide();
                        progress.text( '' ).hide();
                        button.prop( 'disabled', false );
                    }
                } ).fail( function() {
                    clearInterval( pollTimer );
                    spinner.hide();
                    progress.text( '' ).hide();
                    button.prop( 'disabled', false );
                } );
            }

            pollTimer = setInterval( pollStatus, 1500 );

            $.post( ajaxurl, {
                action: 'wpids_scan_plugin',
                _wpnonce: wpidsL10n.scanNonce
            } ).done( function( response ) {
                clearInterval( pollTimer );
                progress.hide();
                spinner.hide();

                if ( response.success && response.data && response.data.notice ) {
                    var notice = response.data.notice;
                    var cls = notice.type === 'error' ? 'notice-error' : 'notice-success';
                    var html = '<div class="notice ' + cls + ' is-dismissible"><p><strong>' + notice.message + '</strong></p></div>';
                    $( '.wpids-wrap h1' ).after( html );
                    $( '.wpids-wrap .notice' ).on( 'click', '.notice-dismiss', function() {
                        $( this ).parent().remove();
                    } );
                    $( document ).trigger( 'wp-updates-notice-added' );
                }
                location.reload();
            } ).fail( function( jqXHR ) {
                clearInterval( pollTimer );
                spinner.hide();
                progress.text( '' ).hide();
                button.prop( 'disabled', false );
                var msg = 'Scan failed. Please try again.';
                if ( jqXHR.responseJSON && jqXHR.responseJSON.data && jqXHR.responseJSON.data.message ) {
                    msg = jqXHR.responseJSON.data.message;
                }
                var html = '<div class="notice notice-error is-dismissible"><p><strong>' + msg + '</strong></p></div>';
                $( '.wpids-wrap h1' ).after( html );
            } );
        } );
    } );
} )( jQuery );
