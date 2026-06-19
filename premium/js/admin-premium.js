( function( $ ) {
    'use strict';

    $( function() {
        var $table = $( '.wp-list-table' );

        if ( $table.length ) {
            var $headerRow = $table.find( 'thead tr' );
            $headerRow.append( '<th>Telemetry</th>' );

            $table.find( 'tbody tr' ).each( function() {
                var status = $( this ).find( 'td:eq(4)' ).text().trim();
                var icon   = status === 'applied' ? 'sending' : '—';
                $( this ).append( '<td>' + icon + '</td>' );
            } );
        }
    } );
} )( jQuery );
