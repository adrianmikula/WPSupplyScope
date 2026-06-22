( function( $ ) {
    'use strict';

    $( function() {
        var $forms = $( 'form[action*="admin-post.php"]' );

        $forms.on( 'submit', '.wpids-apply', function() {
            return confirm( 'Are you sure you want to apply this patch? A full plugin backup will be created before applying.' );
        } );

        $forms.on( 'submit', 'form:has(.button:not(.wpids-apply))', function() {
            return confirm( 'Are you sure you want to rollback this patch?' );
        } );
    } );
} )( jQuery );
