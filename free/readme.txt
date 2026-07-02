=== WP Insecure Dependency Scanner ===
Contributors: adrianmikula
Tags: security, dependencies, composer, vulnerabilities, cve, audit, scanning
Requires at least: 5.8
Tested up to: 6.7
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPLv2 or later

Scans WordPress plugins for vulnerable Composer dependencies and reports CVEs before they become breaches.

== Description ==

WP Insecure Dependency Scanner detects vulnerable Composer packages bundled within your WordPress plugins. Every hour, it scans your active plugins against a continuously updated CVE intelligence feed and displays the results in a clear admin dashboard.

Stop guessing which plugins have unpatched vulnerabilities. Get visibility into the hidden dependency chain of every plugin on your site.

= How It Works =

1. **Discovery** — Every hour, the plugin scans all active WordPress plugins for bundled Composer dependencies and checks them against our cloud CVE API.
2. **Review** — Detected vulnerabilities are listed in the admin screen with CVE details, severity, and affected library information.
3. **Act** — The plugin reports what's vulnerable. Automated patching with health checks and rollback is available in the [premium version](https://codemedicconsulting.netlify.app/?panel=services&item=web-security-pipelines).

= Why Dependency Scanning? =

WordPress plugins often bundle Composer dependencies (Guzzle, Monolog, PHPUnit, etc.) directly in their vendor directory. Plugin authors may not update these dependencies promptly after a CVE is disclosed. Without a scanner, you have no visibility into these hidden risks.

Patchstack and Wordfence block exploit attempts at the perimeter. This plugin tells you what's vulnerable so you can take action — whether that means updating the plugin, replacing it, or upgrading to the premium version for automated file-level patching.

== External Services ==

This plugin connects to a cloud API to retrieve CVE intelligence for WordPress plugin dependencies. This connection is required for the plugin to function — vulnerability data cannot be computed locally. No personally identifiable information is transmitted. The data sent includes: Composer package names and versions, WordPress version, PHP version.

Set the WPIDS_CVE_API_URL constant in your wp-config.php to configure the API endpoint.

Terms of Service: https://github.com/adrianmikula/WPInsecureDependencyScanner
Privacy Policy:   https://github.com/adrianmikula/WPInsecureDependencyScanner

== Installation ==

1. Upload the `wp-insecure-dependency-scanner` folder to the `/wp-content/plugins/` directory.
2. Activate the plugin through the 'Plugins' menu in WordPress.
3. The plugin begins scanning hourly for vulnerable dependencies. Review findings from Tools > Dep Scanner.

== Frequently Asked Questions ==

= Does this plugin modify my files? =

No. The free version is read-only — it scans and reports vulnerabilities but never modifies any files.

= How do I fix the vulnerabilities this plugin finds? =

Update the affected plugin if a newer version is available, replace it with an alternative, or upgrade to the [premium version](https://codemedicconsulting.netlify.app/?panel=services&item=web-security-pipelines) for automated file-level patching with health checks and rollback.

= Can I use this alongside other security plugins? =

Yes. This plugin is complementary to firewalls and WAFs. It focuses on visibility into bundled Composer dependencies that other tools don't inspect.

== Screenshots ==

1. The admin screen showing detected vulnerabilities with CVE details.

== Changelog ==

= 1.0.0 =
* Initial release.
* Hourly scanning of active plugins for bundled Composer dependencies.
* Cloud-based CVE intelligence feed.
* Read-only vulnerability dashboard with CVE details and severity.
* Patch history log.
* Premium module with automated file-level patching, health checks, and rollback.
