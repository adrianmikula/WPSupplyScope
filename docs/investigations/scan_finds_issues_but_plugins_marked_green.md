many plugins are still green/secure when they should be red, e.g. the ultimate wordpress auction plugin.  here are the new logs from the latest ZIP build:


=== SCAN SUMMARY ===
Timestamp:    2026-07-03 10:11:41
Total Time:   10.45s
Memory Peak:  61 MB

--- STEP TIMING ---
  get_plugins_and_manifest      0.2753s
  osv_query                     1.5915s
  classification                0.0000s
  source_scan                   1.1211s
  ast_scan                      4.7671s
  js_scan                       2.6509s
  total                         10.4470s

--- ENVIRONMENT ---
  php_version         8.3.31
  wp_version          7.0
  memory_limit        512M
  max_exec_time       30
  plugins_loaded      25

--- PLUGINS (25) ---
  [RED] Query Monitor
    File:           query-monitor/query-monitor.php
    Composer:       no
    Vulns:          4 (CVE:0 Source:3 AST:1 JS:0)
  [GREEN] Advanced Image Styles
    File:           advanced-image-styles/advanced-image-styles.php
    Composer:       no
    Vulns:          0 (CVE:0 Source:0 AST:0 JS:0)
  [RED] All in one Favicon
    File:           all-in-one-favicon/all-in-one-favicon.php
    Composer:       no
    Vulns:          6 (CVE:0 Source:1 AST:5 JS:0)
  [GREEN] Auto Upload Images
    File:           auto-upload-images/index.php
    Composer:       no
    Vulns:          0 (CVE:0 Source:0 AST:0 JS:0)
  [GREEN] Create Block Theme
    File:           create-block-theme/create-block-theme.php
    Composer:       no
    Vulns:          0 (CVE:0 Source:0 AST:0 JS:0)
  [RED] Download Manager
    File:           download-manager/download-manager.php
    Composer:       no
    Vulns:          11 (CVE:0 Source:0 AST:11 JS:0)
  [RED] Everest Forms
    File:           everest-forms/everest-forms.php
    Composer:       yes
    Source:         vendor/composer/installed.json
    Vulns:          6 (CVE:0 Source:0 AST:6 JS:0)
  [GREEN] Featured Image Admin Thumb
    File:           featured-image-admin-thumb-fiat/featured-image-admin-thumb.php
    Composer:       no
    Vulns:          0 (CVE:0 Source:0 AST:0 JS:0)
  [RED] Featured Image from URL (FIFU)
    File:           featured-image-from-url/featured-image-from-url.php
    Composer:       no
    Vulns:          3 (CVE:0 Source:0 AST:3 JS:0)
  [GREEN] Featured Video Plus
    File:           featured-video-plus/featured-video-plus.php
    Composer:       no
    Vulns:          0 (CVE:0 Source:0 AST:0 JS:0)
  [RED] Gutenberg
    File:           gutenberg/gutenberg.php
    Composer:       no
    Vulns:          2 (CVE:0 Source:0 AST:2 JS:0)
  [GREEN] Hide Featured Image
    File:           hide-featured-image/index.php
    Composer:       no
    Vulns:          0 (CVE:0 Source:0 AST:0 JS:0)
  [RED] jQuery Pin It Button for Images
    File:           jquery-pin-it-button-for-images/jquery-pin-it-button-for-images.php
    Composer:       no
    Vulns:          1 (CVE:0 Source:0 AST:1 JS:0)
  [RED] Kirki
    File:           kirki/kirki.php
    Composer:       no
    Vulns:          1 (CVE:0 Source:0 AST:1 JS:0)
  [GREEN] LatePoint
    File:           latepoint/latepoint.php
    Composer:       no
    Vulns:          0 (CVE:0 Source:0 AST:0 JS:0)
  [RED] Menu Image
    File:           menu-image/menu-image.php
    Composer:       no
    Vulns:          3 (CVE:0 Source:0 AST:3 JS:0)
  [GREEN] Multiple Post Thumbnails
    File:           multiple-post-thumbnails/multi-post-thumbnails.php
    Composer:       no
    Vulns:          0 (CVE:0 Source:0 AST:0 JS:0)
  [GREEN] Plugin Check (PCP)
    File:           plugin-check/plugin.php
    Composer:       yes
    Source:         vendor/composer/installed.json
    Vulns:          0 (CVE:0 Source:0 AST:0 JS:0)
  [RED] Smart Post
    File:           post-carousel/main.php
    Composer:       no
    Vulns:          1 (CVE:0 Source:0 AST:1 JS:0)
  [RED] Simple Full Screen Background Image
    File:           simple-full-screen-background-image/simple-full-screen-background.php
    Composer:       no
    Vulns:          1 (CVE:0 Source:0 AST:1 JS:0)
  [GREEN] Real Testimonials
    File:           testimonial-free/testimonial-free.php
    Composer:       no
    Vulns:          0 (CVE:0 Source:0 AST:0 JS:0)
  [RED] Theme Check
    File:           theme-check/theme-check.php
    Composer:       no
    Vulns:          1 (CVE:0 Source:0 AST:1 JS:0)
  [RED] Ultimate WordPress Auction Plugin
    File:           ultimate-auction/ultimate-auction.php
    Composer:       no
    Vulns:          6 (CVE:0 Source:0 AST:6 JS:0)
  [RED] Ultimate Auction For WooCommerce
    File:           ultimate-woocommerce-auction/ultimate-woocommerce-auction.php
    Composer:       no
    Vulns:          1 (CVE:0 Source:0 AST:1 JS:0)
  [GREEN] Vitepos – Point of Sale (POS) for WooCommerce
    File:           vitepos-lite/vitepos-lite.php
    Composer:       yes
    Source:         vendor/composer/installed.json
    Vulns:          0 (CVE:0 Source:0 AST:0 JS:0)

--- PACKAGES (29) ---
  composer/installers@2.0.1.0 (everest-forms/everest-forms.php)
  scssphp/scssphp@1.13.0.0 (everest-forms/everest-forms.php)
  themegrill/themegrill-sdk@1.0.4.0 (everest-forms/everest-forms.php)
  automattic/vipwpcs@3.0.1.0 (plugin-check/plugin.php)
  clue/stream-filter@1.7.0.0 (plugin-check/plugin.php)
  composer/installers@2.3.0.0 (plugin-check/plugin.php)
  dealerdirect/phpcodesniffer-composer-installer@1.2.1.0 (plugin-check/plugin.php)
  nikic/php-parser@4.19.5.0 (plugin-check/plugin.php)
  nyholm/psr7@1.8.2.0 (plugin-check/plugin.php)
  patrickschur/language-detection@5.3.1.0 (plugin-check/plugin.php)
  php-http/curl-client@2.3.4.0 (plugin-check/plugin.php)
  php-http/discovery@1.20.0.0 (plugin-check/plugin.php)
  php-http/httplug@2.4.1.0 (plugin-check/plugin.php)
  php-http/message@1.16.2.0 (plugin-check/plugin.php)
  php-http/promise@1.3.1.0 (plugin-check/plugin.php)
  phpcsstandards/phpcsextra@1.5.0.0 (plugin-check/plugin.php)
  phpcsstandards/phpcsutils@1.2.1.0 (plugin-check/plugin.php)
  plugin-check/phpcs-sniffs@dev-665-check-asks-users-to-editwrite-to-plugin-use-uploads-folder (plugin-check/plugin.php)
  psr/http-client@1.0.3.0 (plugin-check/plugin.php)
  psr/http-factory@1.1.0.0 (plugin-check/plugin.php)
  psr/http-message@2.0.0.0 (plugin-check/plugin.php)
  sirbrillig/phpcs-variable-analysis@2.11.21.0 (plugin-check/plugin.php)
  squizlabs/php_codesniffer@3.13.5.0 (plugin-check/plugin.php)
  symfony/deprecation-contracts@2.5.4.0 (plugin-check/plugin.php)
  symfony/options-resolver@5.4.45.0 (plugin-check/plugin.php)
  symfony/polyfill-php73@1.33.0.0 (plugin-check/plugin.php)
  symfony/polyfill-php80@1.37.0.0 (plugin-check/plugin.php)
  wp-coding-standards/wpcs@3.3.0.0 (plugin-check/plugin.php)
  appsbd-wp/appsbd-lite@5.0.3.0 (vitepos-lite/vitepos-lite.php)

--- OSV.dev REQUEST BODY ---
  Query: composer/installers@2.0.1
  Query: scssphp/scssphp@1.13.0
  Query: themegrill/themegrill-sdk@1.0.4
  Query: automattic/vipwpcs@3.0.1
  Query: clue/stream-filter@1.7.0
  Query: composer/installers@2.3.0
  Query: dealerdirect/phpcodesniffer-composer-installer@1.2.1
  Query: nikic/php-parser@4.19.5
  Query: nyholm/psr7@1.8.2
  Query: patrickschur/language-detection@5.3.1
  Query: php-http/curl-client@2.3.4
  Query: php-http/discovery@1.20.0
  Query: php-http/httplug@2.4.1
  Query: php-http/message@1.16.2
  Query: php-http/promise@1.3.1
  Query: phpcsstandards/phpcsextra@1.5.0
  Query: phpcsstandards/phpcsutils@1.2.1
  Query: plugin-check/phpcs-sniffs@dev-665-check-asks-users-to-editwrite-to-plugin-use-uploads-folder
  Query: psr/http-client@1.0.3
  Query: psr/http-factory@1.1.0
  Query: psr/http-message@2.0.0
  Query: sirbrillig/phpcs-variable-analysis@2.11.21
  Query: squizlabs/php_codesniffer@3.13.5
  Query: symfony/deprecation-contracts@2.5.4
  Query: symfony/options-resolver@5.4.45
  Query: symfony/polyfill-php73@1.33.0
  Query: symfony/polyfill-php80@1.37.0
  Query: wp-coding-standards/wpcs@3.3.0
  Query: appsbd-wp/appsbd-lite@5.0.3

--- SOURCE CODE SCAN ---
  Plugin: Query Monitor
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/query-monitor/
    [HIGH] Dangerous Function Usage in classes/QM.php
    [HIGH] Dangerous Function Usage in classes/Util.php
    [HIGH] Dangerous Function Usage in collectors/logger.php
  Plugin: Advanced Image Styles
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/advanced-image-styles/
    (no findings)
  Plugin: All in one Favicon
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/all-in-one-favicon/
    [HIGH] Dangerous Function Usage in includes/aio-favicon-backend.php
  Plugin: Auto Upload Images
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/auto-upload-images/
    (no findings)
  Plugin: Create Block Theme
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/create-block-theme/
    (no findings)
  Plugin: Download Manager
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/download-manager/
    (no findings)
  Plugin: Everest Forms
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/everest-forms/
    (no findings)
  Plugin: Featured Image Admin Thumb
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/featured-image-admin-thumb-fiat/
    (no findings)
  Plugin: Featured Image from URL (FIFU)
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/featured-image-from-url/
    (no findings)
  Plugin: Featured Video Plus
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/featured-video-plus/
    (no findings)
  Plugin: Gutenberg
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/gutenberg/
    (no findings)
  Plugin: Hide Featured Image
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/hide-featured-image/
    (no findings)
  Plugin: jQuery Pin It Button for Images
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/jquery-pin-it-button-for-images/
    (no findings)
  Plugin: Kirki
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/kirki/
    (no findings)
  Plugin: LatePoint
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/latepoint/
    (no findings)
  Plugin: Menu Image
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/menu-image/
    (no findings)
  Plugin: Multiple Post Thumbnails
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/multiple-post-thumbnails/
    (no findings)
  Plugin: Plugin Check (PCP)
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/plugin-check/
    (no findings)
  Plugin: Smart Post
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/post-carousel/
    (no findings)
  Plugin: Simple Full Screen Background Image
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/simple-full-screen-background-image/
    (no findings)
  Plugin: Real Testimonials
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/testimonial-free/
    (no findings)
  Plugin: Theme Check
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/theme-check/
    (no findings)
  Plugin: Ultimate WordPress Auction Plugin
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/ultimate-auction/
    (no findings)
  Plugin: Ultimate Auction For WooCommerce
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/ultimate-woocommerce-auction/
    (no findings)
  Plugin: Vitepos – Point of Sale (POS) for WooCommerce
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/vitepos-lite/
    (no findings)

--- JS SCAN ---
  Plugin: Query Monitor
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/query-monitor/
    (no findings)
  Plugin: Advanced Image Styles
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/advanced-image-styles/
    (no findings)
  Plugin: All in one Favicon
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/all-in-one-favicon/
    (no findings)
  Plugin: Auto Upload Images
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/auto-upload-images/
    (no findings)
  Plugin: Create Block Theme
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/create-block-theme/
    (no findings)
  Plugin: Download Manager
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/download-manager/
    (no findings)
  Plugin: Everest Forms
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/everest-forms/
    (no findings)
  Plugin: Featured Image Admin Thumb
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/featured-image-admin-thumb-fiat/
    (no findings)
  Plugin: Featured Image from URL (FIFU)
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/featured-image-from-url/
    (no findings)
  Plugin: Featured Video Plus
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/featured-video-plus/
    (no findings)
  Plugin: Gutenberg
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/gutenberg/
    (no findings)
  Plugin: Hide Featured Image
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/hide-featured-image/
    (no findings)
  Plugin: jQuery Pin It Button for Images
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/jquery-pin-it-button-for-images/
    (no findings)
  Plugin: Kirki
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/kirki/
    (no findings)
  Plugin: LatePoint
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/latepoint/
    (no findings)
  Plugin: Menu Image
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/menu-image/
    (no findings)
  Plugin: Multiple Post Thumbnails
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/multiple-post-thumbnails/
    (no findings)
  Plugin: Plugin Check (PCP)
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/plugin-check/
    (no findings)
  Plugin: Smart Post
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/post-carousel/
    (no findings)
  Plugin: Simple Full Screen Background Image
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/simple-full-screen-background-image/
    (no findings)
  Plugin: Real Testimonials
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/testimonial-free/
    (no findings)
  Plugin: Theme Check
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/theme-check/
    (no findings)
  Plugin: Ultimate WordPress Auction Plugin
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/ultimate-auction/
    (no findings)
  Plugin: Ultimate Auction For WooCommerce
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/ultimate-woocommerce-auction/
    (no findings)
  Plugin: Vitepos – Point of Sale (POS) for WooCommerce
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/vitepos-lite/
    (no findings)

--- AST SCAN ---
  Plugin: Query Monitor
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/query-monitor/
    [CRITICAL][sqli] SQL Injection in collectors/environment.php:79
  Plugin: Advanced Image Styles
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/advanced-image-styles/
    (no findings)
  Plugin: All in one Favicon
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/all-in-one-favicon/
    [HIGH][xss] Reflected XSS in includes/aio-favicon-backend.php:233
    [HIGH][xss] Reflected XSS in includes/aio-favicon-backend.php:306
    [HIGH][xss] Reflected XSS in includes/aio-favicon-backend.php:487
    [HIGH][xss] Reflected XSS in includes/donationloader.php:131
    [CRITICAL][sqli] SQL Injection in includes/donationloader.php:131
  Plugin: Auto Upload Images
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/auto-upload-images/
    (no findings)
  Plugin: Create Block Theme
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/create-block-theme/
    (no findings)
  Plugin: Download Manager
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/download-manager/
    [HIGH][xss] Reflected XSS in src/User/User.php:183
    [CRITICAL][sqli] SQL Injection in src/User/User.php:183
    [HIGH][xss] Reflected XSS in src/User/Login.php:173
    [HIGH][xss] Reflected XSS in src/User/Login.php:219
    [HIGH][xss] Reflected XSS in src/MediaLibrary/MediaAccessControl.php:140
    [HIGH][xss] Reflected XSS in src/Admin/Menu/Packages.php:144
    [CRITICAL][sqli] SQL Injection in src/__/CronJobs.php:71
    [CRITICAL][sqli] SQL Injection in src/__/CronJobs.php:84
    [HIGH][xss] Reflected XSS in src/__/FileSystem.php:223
    [HIGH][xss] Reflected XSS in src/__/Email.php:436
    [HIGH][xss] Reflected XSS in src/__/Apply.php:493
  Plugin: Everest Forms
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/everest-forms/
    [HIGH][xss] Reflected XSS in includes/admin/class-evf-admin-tools.php:222
    [HIGH][xss] Reflected XSS in includes/admin/class-evf-admin-tools.php:257
    [HIGH][xss] Reflected XSS in includes/admin/class-evf-admin-entries-table-list.php:144
    [HIGH][xss] Reflected XSS in includes/admin/class-evf-admin-forms-table-list.php:665
    [CRITICAL][sqli] SQL Injection in includes/admin/class-evf-admin-forms-table-list.php:690
    [HIGH][xss] Reflected XSS in includes/class-evf-ajax.php:2131
  Plugin: Featured Image Admin Thumb
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/featured-image-admin-thumb-fiat/
    (no findings)
  Plugin: Featured Image from URL (FIFU)
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/featured-image-from-url/
    [HIGH][csrf] Missing CSRF Protection in includes/attachment.php:395
    [HIGH][auth_missing] Missing Authorization Check in includes/attachment.php:395
    [HIGH][csrf] Missing CSRF Protection (wp_ajax) in includes/attachment.php:395
  Plugin: Featured Video Plus
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/featured-video-plus/
    (no findings)
  Plugin: Gutenberg
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/gutenberg/
    [HIGH][auth_missing] Missing Authorization Check in build/scripts/block-library/form.php:68
    [CRITICAL][auth_bypass] Authentication Bypass in build/scripts/block-library/form.php:68
  Plugin: Hide Featured Image
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/hide-featured-image/
    (no findings)
  Plugin: jQuery Pin It Button for Images
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/jquery-pin-it-button-for-images/
    [HIGH][xss] Reflected XSS in includes/includes/jpibfi-edd-sl-plugin-updater.php:379
  Plugin: Kirki
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/kirki/
    [HIGH][xss] Reflected XSS in includes/API.php:72
  Plugin: LatePoint
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/latepoint/
    (no findings)
  Plugin: Menu Image
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/menu-image/
    [HIGH][xss] Reflected XSS in freemius/includes/managers/class-fs-admin-notice-manager.php:180
    [HIGH][xss] Reflected XSS in menu-image.php:359
    [HIGH][xss] Reflected XSS in menu-image.php:643
  Plugin: Multiple Post Thumbnails
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/multiple-post-thumbnails/
    (no findings)
  Plugin: Plugin Check (PCP)
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/plugin-check/
    (no findings)
  Plugin: Smart Post
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/post-carousel/
    [HIGH][xss] Reflected XSS in admin/blocks-settings/class-blocks-settings-page.php:866
  Plugin: Simple Full Screen Background Image
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/simple-full-screen-background-image/
    [HIGH][xss] Reflected XSS in includes/admin-page.php:3
  Plugin: Real Testimonials
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/testimonial-free/
    (no findings)
  Plugin: Theme Check
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/theme-check/
    [HIGH][xss] Reflected XSS in theme-check.php:37
  Plugin: Ultimate WordPress Auction Plugin
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/ultimate-auction/
    [HIGH][auth_missing] Missing Authorization Check in ultimate-auction.php:479
    [HIGH][auth_missing] Missing Authorization Check in ultimate-auction.php:696
    [CRITICAL][auth_bypass] Authentication Bypass in ultimate-auction.php:696
    [HIGH][auth_missing] Missing Authorization Check in ultimate-auction.php:786
    [CRITICAL][auth_bypass] Authentication Bypass in ultimate-auction.php:786
    [HIGH][xss] Reflected XSS in ultimate-auction.php:849
  Plugin: Ultimate Auction For WooCommerce
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/ultimate-woocommerce-auction/
    [HIGH][auth_missing] Missing Authorization Check in includes/uwa-misc-functions.php:233
  Plugin: Vitepos – Point of Sale (POS) for WooCommerce
    Dir:   /home/adrian/Studio/plugin-test/wp-content/plugins/vitepos-lite/
    (no findings)

--- ERRORS ---
  (none) 


And here is the technical details table:

Plugin Vulnerabilities
Plugin	Status	Patch Velocity	Composer Vulns	JS Vulns	Source Findings	AST Findings
Query Monitor No data	 High/Critical	No data	—	—	3	—
Source Code Findings
Advanced Image Styles No data	 Secure	No data	—	—	—	—
All in one Favicon No data	 High/Critical	No data	—	—	1	—
Source Code Findings
Auto Upload Images No data	 Secure	No data	—	—	—	—
Create Block Theme No data	 Secure	No data	—	—	—	—
Download Manager No data	 Secure	No data	—	—	—	—
Everest Forms No data	 Secure	No data	—	—	—	—
Featured Image Admin Thumb No data	 Secure	No data	—	—	—	—
Featured Image from URL (FIFU) No data	 Secure	No data	—	—	—	—
Featured Video Plus No data	 Secure	No data	—	—	—	—
Gutenberg No data	 Secure	No data	—	—	—	—
Hide Featured Image No data	 Secure	No data	—	—	—	—
jQuery Pin It Button for Images No data	 Secure	No data	—	—	—	—
Kirki No data	 Secure	No data	—	—	—	—
LatePoint No data	 Secure	No data	—	—	—	—
Menu Image No data	 Secure	No data	—	—	—	—
Multiple Post Thumbnails No data	 Secure	No data	—	—	—	—
Plugin Check (PCP) No data	 Secure	No data	—	—	—	—
Smart Post No data	 Secure	No data	—	—	—	—
Simple Full Screen Background Image No data	 Secure	No data	—	—	—	—
Real Testimonials No data	 Secure	No data	—	—	—	—
Theme Check No data	 Secure	No data	—	—	—	—
Ultimate WordPress Auction Plugin No data	 Secure	No data	—	—	—	—
Ultimate Auction For WooCommerce No data	 Secure	No data	—	—	—	—
Vitepos – Point of Sale (POS) for WooCommerce No data	 Secure


The table and logs are both from the ap-admin plugin page, which is where i ran the scan.  lets use test driven development to approach this.  add more tests around this area, to help us find the problem faster