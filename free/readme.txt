=== WP Insecure Dependency Scanner ===
Contributors: yourname
Tags: security, dependencies, composer, patches, vulnerabilities
Requires at least: 5.8
Tested up to: 6.7
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPLv2 or later

Scans WordPress plugins for vulnerable Composer dependencies and applies file-level security patches automatically.

== Description ==

WP Insecure Dependency Scanner automatically detects vulnerable Composer packages bundled within your WordPress plugins and applies targeted file-level security patches — no manual intervention required.

By combining a continuously updated CVE intelligence feed with surgical file patching, this plugin closes the gap between vulnerability disclosure and patch availability for bundled dependencies.

= How It Works =

1. **Discovery** — Every hour, the plugin scans all active WordPress plugins for bundled Composer dependencies.
2. **Intelligence** — Package names and versions are sent to our cloud CVE API, which matches them against the latest vulnerability data and returns targeted patches.
3. **Patching** — Each patch is applied directly to the vulnerable file within the plugin's vendor directory. Before patching, the original file is backed up.
4. **Health Check** — After patching, the plugin verifies your site returns a healthy HTTP response and checks for PHP errors.
5. **Rollback** — If a patch causes issues, the original file is restored automatically. You can also manually rollback any patch from the admin screen.

= Why File-Level Patching? =

WordPress plugins often bundle Composer dependencies (Guzzle, Monolog, PHPUnit, etc.) directly in their vendor directory. Plugin authors may not update these dependencies promptly after a CVE is disclosed. WP Insecure Dependency Scanner applies the fix directly to the vulnerable file, protecting your site without waiting for the plugin author to release an update.

Patchstack and Wordfence block exploit attempts at the perimeter. This plugin removes the vulnerable code itself — eliminating the attack surface entirely.

== External Services ==

This plugin connects to our cloud API (https://example.com) to retrieve security patch data for WordPress plugin dependencies. This connection is required for the plugin to function — patch intelligence cannot be computed locally. No personally identifiable information is transmitted. The data sent includes: Composer package names and versions, WordPress version, PHP version.

Terms of Service: https://example.com/terms
Privacy Policy:   https://example.com/privacy

== Installation ==

1. Upload the `wp-insecure-dependency-scanner` folder to the `/wp-content/plugins/` directory.
2. Activate the plugin through the 'Plugins' menu in WordPress.
3. The plugin begins scanning automatically on the hourly WordPress cron schedule.

== Frequently Asked Questions ==

= Does this plugin modify my WordPress core files? =

No. The plugin only patches files within other plugins' `vendor/` directories.

= Will patches be lost when a plugin is updated? =

Yes. Plugin updates may overwrite patched vendor files. The plugin re-scans and re-applies patches on its hourly schedule.

= Is this safe? =

Yes. Before applying any patch, the original file content is backed up. A post-patch health check verifies your site is functioning correctly. If a problem is detected, the original file is restored automatically.

== Screenshots ==

1. The admin screen showing applied patches with rollback controls.

== Changelog ==

= 1.0.0 =
* Initial release.
* Automatic hourly scanning of active plugins for bundled Composer dependencies.
* Cloud-based CVE intelligence and patch delivery.
* Automatic file-level patching with pre-patch backup.
* Post-patch health check (HTTP + PHP error log).
* Automatic rollback on patch failure.
* Manual rollback via admin screen.
* 30-day rollback data retention with automatic cleanup.

== Upgrade ==

Additional patch management controls are available at https://example.com/pro
