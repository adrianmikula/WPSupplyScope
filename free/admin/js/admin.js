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

            button.prop( 'disabled', true );
            spinner.show();

            $.post( ajaxurl, {
                action: 'wpids_scan_plugin',
                _wpnonce: wpidsL10n.scanNonce
            } ).done( function( response ) {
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
                var msg = 'Scan failed. Please try again.';
                if ( jqXHR.responseJSON && jqXHR.responseJSON.data && jqXHR.responseJSON.data.message ) {
                    msg = jqXHR.responseJSON.data.message;
                }
                spinner.hide();
                button.prop( 'disabled', false );
                var html = '<div class="notice notice-error is-dismissible"><p><strong>' + msg + '</strong></p></div>';
                $( '.wpids-wrap h1' ).after( html );
            } );
        } );
    } );
} )( jQuery );
