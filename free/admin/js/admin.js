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
    } );
} )( jQuery );
