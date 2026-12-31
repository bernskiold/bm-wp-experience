# Changelog

All notable changes to this project will be documented in this file. This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 4.2.0 - 2026-12-31

Users can now log in with a passkey instead of a password and a two-factor code.

### Before you update

* **Sites that build `WP_HOME` or `WP_SITEURL` from the address in the request**, such as `$_SERVER['HTTP_HOST']`: use a fixed address instead. Otherwise an attacker who knows a password can skip the passkey.
* **Integrations that use the REST API:** a user with a passkey needs an Application Password there. The account password no longer works for that user.

### Added

* Passkeys: users can log in with a fingerprint, face or device PIN instead of a password and a two-factor code. They add passkeys on their profile, or at login when two-factor is required. Adding one on the profile needs the current password, and the user gets an e-mail when a passkey is added or removed. The password of a user with a passkey then needs a second step: the passkey, a two-factor code or a backup code. Needs HTTPS. Telemetry reports added and removed passkeys, and the access review shows how many each user has. See "Passkeys" in the README.

**Full Changelog**: https://github.com/bernskiold/bm-wp-experience/compare/4.1.0...4.2.0

## 4.1.0 - 2026-12-30

**Read this before you update.** Several protections are on by default, and some need a step from you.

### Before you update

* **Sites behind Cloudflare or another proxy:** check that WordPress sees the visitor's IP address. Otherwise one attacker can pause sign-ins for everyone. See "Limits for failed sign-ins" in the README.
* **Integrations that use the REST API:** if `BM_WP_REQUIRE_TWO_FACTOR` is on, give them an Application Password. The account password no longer works for users who must have two-factor.
* **Sites that open PHP files in the uploads folder:** the server now refuses these files. Turn the upload lock off for such a site.
* **Deploys, on sites with Telemetry:** add `wp eval 'do_action( "bm_wpexp_files_deployed" );'` to the end of the deploy script. Otherwise the file check can report your own changes.
* **Access review recipients:** the e-mail now shows who lacks two-factor. Check who receives it.

### After you update

* **nginx:** add the rule that Site Health shows to the server configuration. The upload lock does not work without it.
* **Better Stack:** add the three alerts under "File changes" in the README.
* **Page cache:** clear it, so that the hidden links of the tarpit appear.

### Added

* Send security events (sign-ins, credentials, users and roles, updates, plugins and themes, key settings, exports and failed mail) to Better Stack, with a heartbeat every five minutes. Off until `BM_WP_BETTER_STACK_SOURCE_TOKEN` and `BM_WP_BETTER_STACK_INGESTING_HOST` are defined. See "Setting up Telemetry" in the README.
* Tarpit: traps for AI agents that look for weak points in the site, like our laravel-tarpit package. Reports their IP address to Better Stack, and optionally by e-mail or to the PHP error log. On by default; turn it off by setting `BM_WP_ENABLE_TARPIT` to `false`. See "Setting up the Tarpit" in the README.
* File changes: once a day, sites with Telemetry look for code files that changed outside of an update, and report them to Better Stack. Deploys that change files need an extra step. See "File changes" in the README.
* The Oh Dear application health endpoint is back, and reports whether those events still reach Better Stack. Off until `BM_WP_OH_DEAR_SECRET` is defined. See "Setting up Monitoring" in the README.
* Quarterly access review: e-mails a list of everyone with admin panel access, grouped by role, on the first day of each quarter. Shows the last sign-in, the two-factor status and the application passwords of each user. Off by default; turn it on and set the recipients under Settings → General.
* Limits for failed sign-ins: 5 failures for an account, or 20 from one IP address, pause password sign-ins from that address for 15 minutes. Behind a proxy, first check that Site Health finds the visitor's IP address. Customize with the `bm_wpexp_login_max_attempts` and `bm_wpexp_login_pause_duration` filters.
* Upload lock: the server no longer runs PHP files in the uploads folder. Works on Apache and LiteSpeed; on nginx, Site Health shows the rule to add. Turn it off with `add_filter( 'bm_wpexp_block_php_in_uploads', '__return_false' );`.
* Disable the `/random/` content redirect added in WordPress 7.2 by default, so visitors can't land on random posts of any public post type. Re-enable with `add_filter( 'bm_wpexp_enable_random_content_redirect', '__return_true' );`, then flush the rewrite rules. Has no effect before WordPress 7.2.

### Changed

* Tested up to WordPress 7.2.
* Removed the "Howdy" admin bar tweak. Core's account item always replaced it, and WordPress 7.2 drops "Howdy" from the admin bar itself.

### Fixed

* **Security:** Two-factor authentication no longer turns off on servers without the Imagick PHP extension. On those servers, users with two-factor could sign in with only their password. The QR code is now an SVG image, which needs no PHP extension.
* **Security:** When `BM_WP_REQUIRE_TWO_FACTOR` is on, users who must have two-factor but have not set it up can no longer sign in to the REST API with their account password. They need an Application Password.

### Development

* Tests also run on PHP 8.6 against the latest WordPress.
* `bin/install-wp-tests.sh` takes the test library from wordpress-develop for pre-releases, and for releases that wp-phpunit has no package for yet.

**Full Changelog**: https://github.com/bernskiold/bm-wp-experience/compare/4.0.1...4.1.0

## 4.0.1 - 2026-12-14

### What's Changed

* Prepare CHANGELOG for release by @ErikBernskiold in https://github.com/bernskiold/bm-wp-experience/pull/222
* Release from a manually triggered workflow by @ErikBernskiold in https://github.com/bernskiold/bm-wp-experience/pull/223
* Bump friendsofphp/php-cs-fixer from 3.95.29 to 3.95.30 in the composer-minor-patch group by @dependabot\[bot\] in https://github.com/bernskiold/bm-wp-experience/pull/224
* Bump vite from 8.3.6 to 8.3.8 in the npm-minor-patch group by @dependabot\[bot\] in https://github.com/bernskiold/bm-wp-experience/pull/225
* Bump the composer-minor-patch group with 3 updates by @dependabot\[bot\] in https://github.com/bernskiold/bm-wp-experience/pull/226
* Bump the npm-minor-patch group with 4 updates by @dependabot\[bot\] in https://github.com/bernskiold/bm-wp-experience/pull/227
* Bump phpstan/phpstan from 2.3.6 to 2.3.7 in the composer-minor-patch group by @dependabot\[bot\] in https://github.com/bernskiold/bm-wp-experience/pull/229
* Bump vitest from 5.1.1 to 5.1.2 in the npm-minor-patch group by @dependabot\[bot\] in https://github.com/bernskiold/bm-wp-experience/pull/230
* Keep primary button text white in the admin theme by @annlickander in https://github.com/bernskiold/bm-wp-experience/pull/235

**Full Changelog**: https://github.com/bernskiold/bm-wp-experience/compare/4.0.0...4.0.1

## 4.0.0 - 2026-11-07

### Requirements

- **PHP 8.2** or later and **WordPress 7.0** or later are now required.

### Two-factor authentication improvements

- Stricter verification flow: each sign-in and setup step is tied to a short-lived, single-use session.
- Attempt limiting: after 5 incorrect codes for an account, or 20 from one IP address, verification pauses for 15 minutes. Limits are filterable (`bm_wpexp_two_factor_max_attempts`, `bm_wpexp_two_factor_lockout_duration`, `bm_wpexp_two_factor_client_ip`).
- Each verification code is accepted only once.
- The profile screen now shows and manages the two-factor status of the user being edited.
- Two-factor screens no longer depend on Alpine.js; scripts and styles are enqueued properly.

### Please note

- **REST API basic auth:** accounts with two-factor enabled must use an **Application Password** (Users → Profile → Application Passwords) for basic auth. Integrations using such an account's regular password will receive a 401 until switched. Accounts without two-factor are unaffected.
- **XML-RPC is now disabled** on all sites (affects Jetpack's legacy connection, older mobile app logins and pingbacks). To re-enable, add `add_filter( 'bm_wpexp_disable_xmlrpc', '__return_false' );` in a plugin or mu-plugin.
- Two-factor code screens time out after 10 minutes, and signing in twice within the same 30 seconds requires waiting for the next code.

### Changed

- PHP 8.2 modernisation and additional hardening.
- oEmbed discovery links are now removed correctly on WordPress 7.
- Fixed the response-headers rules not being removed on deactivation.
- Fixed a fatal error when creating a new site in a multisite network.
- Fixed adding users to Matomo when no Matomo site is configured.
- Fixed mail filter priority and tracking in emails.
- Updated links to the new domain.
- Plugin updates use plugin-update-checker 6.

### Development

- Build moved from Laravel Mix to `@wordpress/scripts` 37 on Node 26.
- PHPUnit (145 tests) and Vitest suites, running on PHP 8.2–8.5 × WordPress 7.0 and latest via the shared Bernskiold workflows.

### Added

* Disable remote block patterns from the wordpress.org pattern directory by default. Set `BM_WP_ENABLE_REMOTE_BLOCK_PATTERNS` to `true` to keep them.
* Disable the Font Library (WordPress 6.5+) in the editor by default, so editors can't install external fonts. Re-enable with the `bm_wpexp_enable_font_library` filter.
* Disable the Openverse external media inserter in the editor by default. Re-enable with the `bm_wpexp_enable_openverse` filter.
* Block user enumeration via `?author=N` scans, which otherwise leak login names. Return the `bm_wpexp_block_user_enumeration` filter as `false` to allow it.
* Disable the periodic admin email verification screen shown on login. Re-enable with the `bm_wpexp_enable_admin_email_verification` filter.
* Optionally disable Gravatar (remote avatars) to avoid phoning home to gravatar.com, showing a neutral local placeholder instead. Enabled by default; disable with the `BM_WP_DISABLE_GRAVATAR` constant or by returning the `bm_wpexp_enable_gravatar` filter as `false`.

### Changed

* **Breaking:** The minimum required PHP version is now 8.2.
* **Breaking:** The minimum required WordPress version is now 7.0.
* Modernised the codebase to PHP 8.2 idioms: added a `MatomoRole` backed enum, converted `switch` ladders to `match()`, adopted `str_contains()`/`str_starts_with()`, added parameter/return types, and marked eligible properties `readonly`.
* Inlined the `bernskioldmedia/wp-plugin-base` foundation (`BasePlugin`, the `Hookable` interface, `Installer` and `Multisite_Tab`) as first-party code under a new `Bernskiold\WP\Experience\Core` namespace, and removed the `humbug/php-scoper` prefixing build step and `vendor_prefixed/` directory entirely.
* Bumped all dependencies to their latest versions: `bacon/bacon-qr-code` ^3, `composer/installers` ^2, `postal/postal` ^2 (Guzzle-based), `pragmarx/google2fa` ^9 and `yahnis-elsts/plugin-update-checker` ^5, with the plugin code updated for the new Postal and Plugin Update Checker APIs.

### Developer

* Static analysis now runs on PHPStan 2 with `szepeviktor/phpstan-wordpress`, decoupled from the abandoned devtools package, and the codebase is clean at level 5.

### Fixed

* **Security:** Two-factor recovery codes are now single-use and consumed on login instead of being reusable indefinitely.
* **Security:** The two-factor AJAX handlers now require the `edit_user` capability when a user is logged in, closing an IDOR that allowed any authenticated user to enable, disable or reset another user's 2FA.
* **Security:** Enabling 2FA now requires proof of a validated authenticator (secret plus stored recovery codes), preventing an unauthenticated request from enabling 2FA on — and locking out — an arbitrary account. Removed a debug statement that logged request data.
* Two-factor login enforcement now respects the per-role restriction instead of applying to every user.
* Site Health custom checks are now registered on the `site_status_tests` filter (previously an action, so the returned checks were silently discarded and never appeared).
* `Matomo::get_subdomains_domain()` now returns the configured domain string instead of being incorrectly typed as `bool`.
* `Matomo_Api::make_request()` returns a proper error object on failure, so connection/API errors are no longer treated as success (which previously stored sites with an id of `0`).
* `Helpers::is_network_active()` now resolves the correct plugin file and works on multisite.
* WooCommerce marketing-feature removal no longer unsets the wrong feature when "marketing" is absent.
* Configuration/secret file-permission health checks now evaluate exposure correctly (a locked `0600` `.env` is no longer reported as critical; a world-readable `0644` `wp-config.php` is now flagged).
* The analytics and mail admin tabs now render the Visit/Dashboard links correctly.
* REST basic-auth no longer emits a warning when only a username is supplied, and the REST "disable comments" filter now blocks insertion instead of returning `null`.
* Hardened against PHP 8.1/8.2 "passing null to non-nullable" deprecations across the mail, security, cleanup, admin and htaccess modules.
* Block editor styling now loads inside the iframed post editor. WordPress 7.0 always iframes the editor, so the styles are enqueued through `enqueue_block_assets` (which runs inside the iframe) instead of `admin_enqueue_scripts` (which only reaches the parent frame).
* The Download Manager admin styles no longer risk a fatal when `get_current_screen()` returns `null`.

## 3.11.6 - 2023-12-08

### What's Changed

* Bump actions/checkout from 3 to 4 by @dependabot in https://github.com/bernskiold/bm-wp-experience/pull/110
* Bump dependabot/fetch-metadata from 1.5.1 to 1.6.0 by @dependabot in https://github.com/bernskiold/bm-wp-experience/pull/105
* Upgrade NPM packages (automated) by @github-actions in https://github.com/bernskiold/bm-wp-experience/pull/104
* Upgrade NPM packages (automated) by @github-actions in https://github.com/bernskiold/bm-wp-experience/pull/112
* Bump postcss and postcss-preset-env by @dependabot in https://github.com/bernskiold/bm-wp-experience/pull/113
* Mail Settings by @annlickander in https://github.com/bernskiold/bm-wp-experience/pull/119
* Bump browserify-sign from 4.2.1 to 4.2.2 by @dependabot in https://github.com/bernskiold/bm-wp-experience/pull/118
* Bump actions/setup-node from 3 to 4 by @dependabot in https://github.com/bernskiold/bm-wp-experience/pull/117
* Bump @babel/traverse from 7.23.0 to 7.23.2 by @dependabot in https://github.com/bernskiold/bm-wp-experience/pull/116
* Bump stefanzweifel/git-auto-commit-action from 4 to 5 by @dependabot in https://github.com/bernskiold/bm-wp-experience/pull/115
* Upgrade NPM packages (automated) by @github-actions in https://github.com/bernskiold/bm-wp-experience/pull/114

**Full Changelog**: https://github.com/bernskiold/bm-wp-experience/compare/3.11.5...3.11.6

## 3.11.5 - 2023-09-18

Fixes a bug where faulty code was introduced in the Mail module.

**Full Changelog**: https://github.com/bernskiold/bm-wp-experience/compare/3.11.4...3.11.5

## 3.11.4 - 2023-09-18

### What's Changed

- Make it possible to only use SMTP for some sites in a multisite by @annlickander in https://github.com/bernskiold/bm-wp-experience/pull/111

**Full Changelog**: https://github.com/bernskiold/bm-wp-experience/compare/3.11.3...3.11.4

## 3.11.3 - 2023-08-31

### What's Changed

- User access to admin pages by @annlickander in https://github.com/bernskiold/bm-wp-experience/pull/108
- Default URL to analytics by @annlickander in https://github.com/bernskiold/bm-wp-experience/pull/109

**Full Changelog**: https://github.com/bernskiold/bm-wp-experience/compare/3.11.2...3.11.3

## 3.11.2 - 2023-08-09

### What's Changed

- Fix issue where we get a warning about wp being undefined by @annlickander in https://github.com/bernskiold/bm-wp-experience/pull/106
- fix issue where we get a warning about foreach when removing the lite… by @annlickander in https://github.com/bernskiold/bm-wp-experience/pull/107
- Fix issue where we get a warning for using an Imagick function when Imagick is not enabled

**Full Changelog**: https://github.com/bernskiold/bm-wp-experience/compare/3.11.1...3.11.2

## 3.11.1 - 2023-06-26

### What's changed?

- Fixed an issue where the tracking URL was not properly set when using the Matomo Sync.
- Save matomo site ID before automated sync is enabled to prevent cases where a duplicate website was mistakenly created

**Full Changelog**: https://github.com/bernskiold/bm-wp-experience/compare/3.11.0...3.11.1

## 3.11.0 - 2023-06-26

### What's Changed

- Upgrade NPM packages (automated) by @github-actions in https://github.com/bernskiold/bm-wp-experience/pull/93
- Improve Comments Disabling by @ErikBernskiold in https://github.com/bernskiold/bm-wp-experience/pull/100
- Bump dependabot/fetch-metadata from 1.3.5 to 1.4.0 by @dependabot in https://github.com/bernskiold/bm-wp-experience/pull/99
- Bump peter-evans/create-pull-request from 4 to 5 by @dependabot in https://github.com/bernskiold/bm-wp-experience/pull/98
- Bump webpack from 5.75.0 to 5.76.1 by @dependabot in https://github.com/bernskiold/bm-wp-experience/pull/97
- Automated Matomo Sync by @annlickander in https://github.com/bernskiold/bm-wp-experience/pull/101
- Upgrade NPM packages (automated) by @github-actions in https://github.com/bernskiold/bm-wp-experience/pull/103
- Bump dependabot/fetch-metadata from 1.4.0 to 1.5.1 by @dependabot in https://github.com/bernskiold/bm-wp-experience/pull/102

**Full Changelog**: https://github.com/bernskiold/bm-wp-experience/compare/3.10.3...3.11.0

## 3.10.3 - 2023-01-17

### What's Changed

- Add support for sending mail via Postal by @ErikBernskiold in https://github.com/bernskiold/bm-wp-experience/pull/87
- Upgrade NPM packages (automated) by @github-actions in https://github.com/bernskiold/bm-wp-experience/pull/88
- Bump dependabot/fetch-metadata from 1.3.4 to 1.3.5 by @dependabot in https://github.com/bernskiold/bm-wp-experience/pull/89
- Bump loader-utils from 1.4.0 to 1.4.2 by @dependabot in https://github.com/bernskiold/bm-wp-experience/pull/91
- Bump json5 from 1.0.1 to 1.0.2 by @dependabot in https://github.com/bernskiold/bm-wp-experience/pull/92
- Hide litespeed admin page for non superadmins by @annlickander in https://github.com/bernskiold/bm-wp-experience/pull/94

**Full Changelog**: https://github.com/bernskiold/bm-wp-experience/compare/3.10.2...3.10.3

## 3.10.2 - 2022-10-06

### What's Changed

- Make sure we get the url option if multisite by @annlickander in https://github.com/bernskiold/bm-wp-experience/pull/86

**Full Changelog**: https://github.com/bernskiold/bm-wp-experience/compare/3.10.1...3.10.2

## 3.10.1 - 2022-10-05

### What's Changed

- Add the missing FacetWp file by @annlickander in https://github.com/bernskiold/bm-wp-experience/pull/85

**Full Changelog**: https://github.com/bernskiold/bm-wp-experience/compare/3.10.0...3.10.1

## 3.10.0 - 2022-10-05

### What's Changed

- Don't let facetwp run their pre_get_post on tribe_events queries by @annlickander in https://github.com/bernskiold/bm-wp-experience/pull/84
- Bump dependabot/fetch-metadata from 1.3.3 to 1.3.4 by @dependabot in https://github.com/bernskiold/bm-wp-experience/pull/83
- Upgrade NPM packages (automated) by @github-actions in https://github.com/bernskiold/bm-wp-experience/pull/81

**Full Changelog**: https://github.com/bernskiold/bm-wp-experience/compare/3.9.0...3.10.0

## 3.9.0 - 2022-09-21

### What's Changed

- Remove user autocomplete from editor and make it possible to override by @annlickander in https://github.com/bernskiold/bm-wp-experience/pull/82

**Full Changelog**: https://github.com/bernskiold/bm-wp-experience/compare/3.8.2...3.9.0

## 3.8.2 - 2022-09-05

### What's Changed

- Changed the iframe URL to the correct one

**Full Changelog**: https://github.com/bernskiold/bm-wp-experience/compare/3.8.1...3.8.2

## 3.8.1 - 2022-09-04

### What's Changed

- Upgrade NPM packages (automated) by @github-actions in https://github.com/bernskiold/bm-wp-experience/pull/80
- Fixed a vendor prefix error that caused the entire site to get a fatal error
- Changed the production URL on the my website embed

**Full Changelog**: https://github.com/bernskiold/bm-wp-experience/compare/3.8.0...3.8.1

## 3.8.0 - 2022-09-02

### What's Changed

- Bump montudor/action-zip from 0.1.0 to 1 by @dependabot in https://github.com/bernskiold/bm-wp-experience/pull/71
- Bump actions/upload-artifact from 2 to 3 by @dependabot in https://github.com/bernskiold/bm-wp-experience/pull/73
- Bump actions/checkout from 2 to 3 by @dependabot in https://github.com/bernskiold/bm-wp-experience/pull/72
- Bump peter-evans/create-pull-request from 3 to 4 by @dependabot in https://github.com/bernskiold/bm-wp-experience/pull/70
- Bump terser from 4.8.0 to 4.8.1 by @dependabot in https://github.com/bernskiold/bm-wp-experience/pull/69
- Bump minimist from 1.2.5 to 1.2.6 by @dependabot in https://github.com/bernskiold/bm-wp-experience/pull/65
- Bump async from 2.6.3 to 2.6.4 by @dependabot in https://github.com/bernskiold/bm-wp-experience/pull/64
- Upgrade NPM packages (automated) by @github-actions in https://github.com/bernskiold/bm-wp-experience/pull/74
- Matomo Tracking Module by @ErikBernskiold in https://github.com/bernskiold/bm-wp-experience/pull/75
- Add "My Website" Dashboard by @ErikBernskiold in https://github.com/bernskiold/bm-wp-experience/pull/76
- Multisite support for Matomo by @annlickander in https://github.com/bernskiold/bm-wp-experience/pull/79
- fixes issue with missing function when activating new user by @annlickander in https://github.com/bernskiold/bm-wp-experience/pull/77
- Upgrade NPM packages (automated) by @github-actions in https://github.com/bernskiold/bm-wp-experience/pull/78

### New Contributors

- @github-actions made their first contribution in https://github.com/bernskiold/bm-wp-experience/pull/74

**Full Changelog**: https://github.com/bernskiold/bm-wp-experience/compare/3.7.0...3.8.0

## 3.7.0 - 2022-06-14

### Added

- Added filter to remove Jetpack promotions in WooCommerce

## 3.6.0 - 2022-06-07

### Added

- Hide submenus and panels from Download Manager ([#68](https://github.com/bernskiold/bm-wp-experience/pull/68))

## 3.5.0 - 2022-05-31

### Added

- Remove Simple History Dashboard Widget ([#67](https://github.com/bernskiold/bm-wp-experience/pull/67))
- Add default settings to Download Manager ([#66](https://github.com/bernskiold/bm-wp-experience/pull/66))

## 3.4.2 - 2022-05-03

## Changed

- remove ohdear functionality ([#63](https://github.com/bernskiold/bm-wp-experience/pull/63))

## 3.4.0 - 2022-03-17

## Added

- Hide plugin ads in the admin panel ([#61](https://github.com/bernskiold/bm-wp-experience/pull/61))
- Add custom block editor styling for better experience ([#60](https://github.com/bernskiold/bm-wp-experience/pull/60))

## Fixed

- Fatal error because of the wrong name on a function in the Comments Module ([#59](https://github.com/bernskiold/bm-wp-experience/pull/59))

## Dependency Updates

- Bump nanoid from 3.1.30 to 3.2.0 ([#56](https://github.com/bernskiold/bm-wp-experience/pull/56))
- Bump follow-redirects from 1.14.7 to 1.14.8 ([#58](https://github.com/bernskiold/bm-wp-experience/pull/58))

## 3.3.3 - 2022-03-02

## Fixed

- Issue with search not working with special characters

## 3.3.2 - 2022-02-02

## Fixed

- Fixed issue with yoast metabox after removing it ([#57](https://github.com/bernskiold/bm-wp-experience/pull/57))

## 3.3.1 - 2022-01-14

## Fixed

- Mailer integration was not loading the right Hookable class ([#55](https://github.com/bernskiold/bm-wp-experience/pull/55))

## 3.3.0 - 2022-01-14

## Added

- Seriously Simple Podcasting Integration: Show all episodes in feed ([#54](https://github.com/bernskiold/bm-wp-experience/pull/54))
- Add support for SMTP e-mail sending ([#52](https://github.com/bernskiold/bm-wp-experience/pull/52))

## Dependency Updates

- Bump follow-redirects from 1.14.5 to 1.14.7 ([#53](https://github.com/bernskiold/bm-wp-experience/pull/53))

## 3.2.1 - 2021-12-17

## Fixed

- File would be loaded twice causing error ([#51](https://github.com/bernskiold/bm-wp-experience/pull/51))

## 3.2.0 - 2021-12-17

## Added

- OhDear Application Health Integration ([#49](https://github.com/bernskiold/bm-wp-experience/pull/49))

## Changed

- Weaker checks for file permissions ([#50](https://github.com/bernskiold/bm-wp-experience/pull/50))

## 3.1.0 - 2021-12-04

## Added

- Add security headers to .htaccess on activation ([#48](https://github.com/bernskiold/bm-wp-experience/pull/48))
- Add support for two-factor authentication ([#47](https://github.com/bernskiold/bm-wp-experience/pull/47))

## 3.0.2 - 2021-11-27

## Fixed

- Fix warning on block editor ([#46](https://github.com/bernskiold/bm-wp-experience/pull/46))

## 3.0.1 - 2021-11-27

### Fixed

- Fixes the release action so that the auto-updater script will work properly when downloading the ZIP.

## 3.0.0 - 2021-11-27

### Added

- Site health checks for configuration file permissions.
- Opinionated WooCommerce tweaks for performance and experience.
- SearchWP Integration for opinionated tweaks.
- Possibility to disable prettifying search URL. By default search URL will be prettified but can be overridden by defining `BM_WP_PRETTIFY_SEARCH_URL` as false in the config.

### Changed

- Refactored plugin to use our Plugin Base and PSR-4 autoloading.
- Added more passwords to our weak passwords list.
- 

### Fixed

- An `is_plugin_active` check would fail on some environments.

## \[2.2.0\] - 2021-10-07

### Changed

- By default, custom CSS will no longer be split out to its own file. To continue doing this, set `bm_wpexp_custom_css_as_file` to true.
- If `bm_wpexp_custom_css_as_file` is set to true, we will now hook into the inline small CSS system which inlines small CSS files automatically up to a global limit per page.

## \[2.1.1\] - 2021-08-27

### Added

- Added filter to hide only the BM help widget.

## \[2.1.0\] - 2021-07-31

### Added

- Remove Yoast SEO metabox in the block editor.

### Fixed

- Fixed a few PHP warnings (isset and static function call).

## \[2.0.0\] - 2021-07-16

### Added

- Remove color scheme picker by default. Can be overridden via filter `bm_wpexp_remove_color_scheme_picker`.
- Disable comments by default. Can be overridden by defining `BM_WP_ENABLE_COMMENTS` as true in the config.
- Remove Yoast SEO dashboard widget.
- Feature to disable update notices when website is on maintenance plan. To use, set `BM_WP_HAS_MAINTENANCE_PLAN` to true.
- Remove the Site Health dashboard widget if on maintenance plan.
- Remove the help tab.
- Remove import/export pages unless `BM_WP_ENABLE_IMPORT_EXPORT` is set to `true`.
- Custom branded admin theme.
- Add our help widget with support docs.
- If Admin Columns Pro is active, we load a set of upgraded admin column views.
- Remove ACF settings if on production.
- Dashboard widget highlighting BM Academy posts.

### Changed

- Renamed the `Authors` class to more generic `Users`.
- On multisite users need to be super admins in order to see environment notice.

### Fixed

- Dashboard widgets are now removed on network admin too.

## \[1.4.0\] - 2021-03-12

### Added

- Public notice for logged in admins to clearly show when on a staging environment. (#34)
- Notice in the admin bar showing environment for admins. (#34)
- Prevent non-production environments from being indexed. (#35)
- Multisite: Make password resets use the local blog and not the main blog. (#33)

### Changed

- Renamed the `bm_wpexp_authors_whitelisted_domains` to `bm_wpexp_authors_allowlisted_domains`.
- Environment control of when weak passwords are allowed is now done via `wp_get_environment_type` instead of via TLD.

### Removed

- `bm_wpexp_test_tlds` no longer exists as it is not necessary.

## \[1.3.0\] - 2021-01-30

### Added

- Fix for REST API pagination with pages that caused duplicates in Gutenberg, until WordPress fixes this in core.

### Changed

- Hook custom stylesheet much later to try and override most other loaded styles.
- Updated the BM logo. We've got a new one.

### Fixed

- Custom styles weren't loaded in the editor.

## \[1.2.0\] - 2020-10-17

### Added

- Sanitization of upload filenames. No more bad characters that cause problems.

### Changed

- No longer whitelist BM dev domains for author indexing.

### Fixed

- Added missing namespaces to some files.

### Removed

- Support beacon because of low usage.
- Non-working ACF license management.

## \[1.1.1\] - 2020-10-04

### Added

- A constant `BM_WP_DISABLE_FEED_URLS` that controls whether the feed URLs will be cleaned or not. Defaults to current behavior which is true.

### Changed

- Updated the composer.json for proper formatting.
- Removing dev scripts from the committed composer vendor folder.

### Fixed

- An issue where the extra CSS file saving would overrite on multisite.

### Removed

- Unused folders that were left as placeholders.

## \[1.1.0\] - 2020-08-12

### Added

- Custom CSS added via the customizer now saves to a local file instead of being loaded inline.
- Disables the block directory added in WP 5.5. Define `BM_WP_ENABLE_BLOCK_DIRECTORY` as true in your config to re-enable.

### Changed

- Upgrade the Github Plugin Update Checker to the latest version. The new version has a different classname, reflected in `bm-wp-experience.php`.
