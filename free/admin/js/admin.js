( function( $ ) {
    'use strict';

    $( function() {
        $( 'form[action*="admin-post.php"]' ).on( 'submit', function() {
            return confirm( 'Are you sure you want to rollback this patch?' );
        } );
    } );
} )( jQuery );
