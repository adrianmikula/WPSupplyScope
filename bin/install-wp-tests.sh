#!/bin/bash
# install-wp-tests.sh
# Adapted from the WordPress Core test suite installer.
# Usage: bash install-wp-tests.sh wordpress_test root '' localhost latest

set -ex

DB_NAME=$1
DB_USER=$2
DB_PASS=$3
DB_HOST=$4
WP_VERSION=${5-latest}

WP_TESTS_DIR=${WP_TESTS_DIR-/tmp/wordpress-tests-lib}
WP_CORE_DIR=${WP_CORE_DIR-/tmp/wordpress}

download() {
    if [ `which curl` ]; then
        curl -s "$1" > "$2";
    else
        wget -nv -O "$2" "$1"
    fi
}

if [ ! -d /tmp/wordpress-tests-lib ]; then
    mkdir -p /tmp/wordpress-tests-lib
fi

if [ ! -f /tmp/wordpress-tests-lib/includes/functions.php ]; then
    echo "Fetching WordPress test suite..."
    download https://develop.svn.wordpress.org/trunk/wp-tests-config-sample.php /tmp/wordpress-tests-lib/wp-tests-config.php
    download https://develop.svn.wordpress.org/trunk/tests/phpunit/includes/functions.php /tmp/wordpress-tests-lib/includes/functions.php
    download https://develop.svn.wordpress.org/trunk/tests/phpunit/includes/bootstrap.php /tmp/wordpress-tests-lib/includes/bootstrap.php
    download https://develop.svn.wordpress.org/trunk/tests/phpunit/includes/telemetry.php /tmp/wordpress-tests-lib/includes/telemetry.php
    download https://develop.svn.wordpress.org/trunk/tests/phpunit/includes/exceptions.php /tmp/wordpress-tests-lib/includes/exceptions.php
    download https://develop.svn.wordpress.org/trunk/tests/phpunit/includes/spy-rest-server.php /tmp/wordpress-tests-lib/includes/spy-rest-server.php
    download https://develop.svn.wordpress.org/trunk/tests/phpunit/includes/testcase-ajax.php /tmp/wordpress-tests-lib/includes/testcase-ajax.php
    download https://develop.svn.wordpress.org/trunk/tests/phpunit/includes/testcase-canonical.php /tmp/wordpress-tests-lib/includes/testcase-canonical.php
    download https://develop.svn.wordpress.org/trunk/tests/phpunit/includes/testcase-multisite.php /tmp/wordpress-tests-lib/includes/testcase-multisite.php
    download https://develop.svn.wordpress.org/trunk/tests/phpunit/includes/testcase-rest.php /tmp/wordpress-tests-lib/includes/testcase-rest.php
    download https://develop.svn.wordpress.org/trunk/tests/phpunit/includes/testcase-xmlrpc.php /tmp/wordpress-tests-lib/includes/testcase-xmlrpc.php
    download https://develop.svn.wordpress.org/trunk/tests/phpunit/includes/testcase.php /tmp/wordpress-tests-lib/includes/testcase.php
    download https://develop.svn.wordpress.org/trunk/tests/phpunit/includes/trac.php /tmp/wordpress-tests-lib/includes/trac.php
    download https://develop.svn.wordpress.org/trunk/tests/phpunit/includes/utils.php /tmp/wordpress-tests-lib/includes/utils.php
    download https://develop.svn.wordpress.org/trunk/tests/phpunit/includes/wp.php /tmp/wordpress-tests-lib/includes/wp.php
fi

if [ ! -f /tmp/wordpress-tests-lib/wp-tests-config.php ]; then
    sed -i "s:dirname( __FILE__ ) . '/src/':'dirname( __FILE__ ) . '/':'g" /tmp/wordpress-tests-lib/wp-tests-config.php
    sed -i "s/youremptytestdbnamehere/$DB_NAME/" /tmp/wordpress-tests-lib/wp-tests-config.php
    sed -i "s/yourusernamehere/$DB_USER/" /tmp/wordpress-tests-lib/wp-tests-config.php
    sed -i "s/yourpasswordhere/$DB_PASS/" /tmp/wordpress-tests-lib/wp-tests-config.php
    sed -i "s|localhost|${DB_HOST}|" /tmp/wordpress-tests-lib/wp-tests-config.php
fi

if [ ! -d /tmp/wordpress ]; then
    echo "Fetching WordPress core..."
    if [ "$WP_VERSION" = "latest" ]; then
        download https://wordpress.org/latest.tar.gz /tmp/wordpress-latest.tar.gz
    else
        download https://wordpress.org/wordpress-${WP_VERSION}.tar.gz /tmp/wordpress-latest.tar.gz
    fi
    tar -xzf /tmp/wordpress-latest.tar.gz -C /tmp
    mv /tmp/wordpress /tmp/wordpress
fi

echo "WordPress test suite installed at $WP_TESTS_DIR"
echo "WordPress core installed at $WP_CORE_DIR"
