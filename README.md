# BM WP Experience

On a typical WordPress setup there are many small tweaks that we do all the time. Helping with workflow, security or performance.

We call this our WordPress Experience because it's an opinionated set of features that make sense for a majority of our builds. Whether they are on
the [Company Cloud platform](https://companycloud.io) or an install with any theme or plugins. It's simply the way we like WordPress.

For almost every feature there is a filter, constant or action allowing you to customize the behavior.

## Requirements

- WordPress 7.0 or higher
- PHP 8.2 or higher

## What do we do?

### Company Cloud

- Adds link to a "My Website" dashboard powered by BM360.

### Access Review

- E-mail a list of everyone with admin panel access, grouped by role, on the first day of each quarter. Turn it on and set the recipients under Settings → General. Only sent from production environments.
- For each user, the list shows the last sign-in, whether two-factor authentication is on, the number of passkeys, and the application passwords with their last use. The plugin records sign-ins from the moment it is updated, also while the review is off.

### Admin & Admin Bar

- Add slight Bernskiold branding
- Add links to Bernskiold help and support
- Clean up the admin bar with less important nodes (Comments, Yoast SEO, New Draft, Customizer)
- Remove lesser used dashboard widgets.
- Remove import/export pages by default and only show them if `BM_WP_ENABLE_IMPORT_EXPORT` is set to true. Most of the time we don't need this.
- Custom branded admin theme in our colors.
- Removes ACF settings if on production environment.
- Removes ads from a series of plugins

### Block Editor

- Disable the block directory.
- Disable remote block patterns from the .org pattern directory unless specified by `BM_WP_ENABLE_REMOTE_BLOCK_PATTERNS`.
- Disable the Font Library (WordPress 6.5+) so editors can't install external fonts. Re-enable with the `bm_wpexp_enable_font_library` filter.
- Disable the Openverse external media inserter. Re-enable with the `bm_wpexp_enable_openverse` filter.
- Remove Yoast SEO metabox in the block editor.
- Styles the post editor and title to be less part of the page and more title to better go with the template.
- Disable User Autocomplete unless specified by `BM_WP_ALLOW_USER_AUTOCOMPLETE`.

### Cleanup

- Remove WordPress version/generator info from header.
- Rewrite the search URL to a nice url (`/search/{query}`) instead of query variable unless specified by `BM_WP_PRETTIFY_SEARCH_URL`
- Prevent empty search queries from redirecting to home page
- Disable emoji styles
- Remove links to feeds unless specified by `BM_WP_DISABLE_FEED_URLS`.
- Disable the periodic admin email verification screen. Re-enable with the `bm_wpexp_enable_admin_email_verification` filter.
- Disable the `/random/` content redirect (WordPress 7.2+), which sends visitors to a random post. Re-enable with the `bm_wpexp_enable_random_content_redirect` filter.

### Comments

- Disable comments on site or network. Can be overridden with `BM_WP_ENABLE_COMMENTS`.

### Customizer

- Option to enqueues extra CSS from the customizer to a file instead of printing inline.

### Environments

- Show environment notice in admin bar for administrators.
- Show staging environment notice publically for administrators.
- Disable indexing for non-production environments.

### Matomo

- Integrates with BM Analytics for easy configuration.
- Configure the tracking code with common settings through filters.
- Ability to configure another Matomo instance for the tracking code.
- Automatically tracks site search.
- Enable automatic connection with Matomo by defining `BM_WP_ENABLE_AUTOMATIC_MATOMO`

### Mail

- Allows easy configuration of sending via SMTP instead of PHP Sendmail.
- Allows easy configuration of sending via [Postal](https://www.oderland.se/postal) instead of SMTP or PHP Sendmail.

### Media

- Sanitize uploaded file names from non-ASCII characters.

### Multisite

- Have password resets go through the local site where the user is signing in, instead of the main site.

### Monitoring

- Send security events to Better Stack. See [Setting up Telemetry](#setting-up-telemetry).
- Look for changed code files once a day, and report them to Better Stack. See [File changes](#file-changes).
- Let Oh Dear alert you when those events stop arriving. See [Setting up Monitoring](#setting-up-monitoring).

### Plugins

- Include a tab with suggested plugins from Bernskiold.
- Add a warning when disabling this plugin.

### REST API

- Restrict all API endpoints by default unless defined by `BM_WP_RESTRICT_REST_API` (all, users, none).
- Fixes a WP bug where pagination isn't working when sorting by menu order.

### Integration: SearchWP

The SearchWP integration automatically runs if SearchWP is active.

- Enables adding the license key via the `SEARCH_WP_LICENSE_KEY` in config.
- Disabled admin bar entry.

### Security

- Add two-factor authentication support.
- Ability to force two-factor authentication for the website.
- Let users log in with a passkey instead of a password and a two-factor code. See [Passkeys](#passkeys).
- Force non-local environments to use strong passwords.
- Prevent users from using explicitly defined weak passwords.
- Pause password sign-ins for 15 minutes after 5 failures for an account, or 20 from one IP address. See [Limits for failed sign-ins](#limits-for-failed-sign-ins).
- Default to disabling the core file editor from admin.
- Adds common-sense default HTTP headers to .htaccess on install.
- Adds rule to .htaccess to disable XMLRPC.
- Stop the server from running PHP files in the uploads folder, with a rule in the .htaccess file of that folder. The rule is added within a day of an update, and comes back if someone removes it. On nginx, Site Health shows the rule to add to the server configuration.

### Seriously Simple Podcasting

- Always show all (100 000) episodes of a podcast in the podcast feed that goes out to platforms.

### Site Health

- If the site has its own `robots.txt` file, check that it has the rules for the [tarpit](#setting-up-the-tarpit).
- Check that `wp-config.php` is secured properly.
- Check that the site sees the IP address of its visitors, and not of a proxy.
- Check that the server does not run PHP files in the uploads folder. The check creates a harmless PHP file there, opens it, and deletes it.
- If an `.env` file exists in the public directory, check that it is secured.
- Check that our Company Cloud configuration files in `config/` are secured if it is placed in the web root.

### Tarpit

- Trap AI agents that look for weak points in the site, and report their IP address. On by default; turn it off with `BM_WP_ENABLE_TARPIT`. See [Setting up the Tarpit](#setting-up-the-tarpit).

### Updates

- Ability to hide update notices by defining `BM_WP_HAS_MAINTENANCE_PLAN` in the config.

### Users

- Prevent agency users from being indexed.
- Block user enumeration via `?author=N` scans, which otherwise leak login names.
- Optionally disable Gravatar (remote avatars) to avoid phoning home to gravatar.com, showing a neutral local placeholder instead. Enabled by default; disable with `BM_WP_DISABLE_GRAVATAR`.
- Remove color scheme picker.

### WooCommerce

The WooCommerce integration automatically runs if WooCommerce is active.

- Disable startup wizard.
- Disable marketing section.
- Suppress notice about connecting store to WC.com.
- Remove suggestions from WooCommerce marketplace.
- Remove extension library from menus.
- Remove SkyVerge support dashboard.
- Hide some dashboard widgets.
- Remove WooCommerce widgets.
- Hide notice to install WC Admin.
- Remove order processing count in admin menu.
- Remove usage tracker cron event.
- Disables password strength meter.
- Removes assets on non-woocommerce pages.
- Removes fragments on non-woocommerce pages.

## Constants & Filters

### Company Cloud

`BM_WP_WEBSITE_UUID` - Set the website UUID from BM360. Don't forget to add the server IP to the website in BM360 to allow access.
`bm_wpexp_show_admin_page_cc_dashboard` - Disable the admin page for the dashboard, even if the UUID is set.

### Access Review

`bm_wpexp_access_review_roles_without_access` - Customize the array of roles left out of the access review. Defaults to roles that can only edit their own profile, such as subscribers and WooCommerce customers.

### Admin

**Enable Import/Export Screens:** By default we hide the import/export pages. If you need these in the menu, set `BM_WP_ENABLE_IMPORT_EXPORT` to `true`.

**Show ads from plugins:** If you for some reason would like to show ads from plugins in the admin, you can set the `bm_wpexp_enable_admin_ad_blocker` filter to
false: `add_filter( 'bm_wpexp_enable_admin_ad_blocker', '__return_false' )`.

`bm_wpexp_custom_admin_theme` - Return false to disable our custom branding.
`bm_wpexp_show_help_widget` - Return false to hide the BM help widget.
`bm_wpexp_show_admin_page_support` - Return false to hide the support admin page.

### Block Editor

**Enable Block Directory:** By default the block directory is disabled. Define and set `BM_WP_ENABLE_BLOCK_DIRECTORY` to `false` to allow it.

**Enable Remote Block Patterns:** By default remote block patterns from the .org pattern directory are disabled. Define and set `BM_WP_ENABLE_REMOTE_BLOCK_PATTERNS` to `true` to allow them.

`bm_wpexp_enable_font_library` - Return `true` to re-enable the Font Library (WordPress 6.5+) in the editor.

`bm_wpexp_enable_openverse` - Return `true` to re-enable the Openverse external media inserter in the editor.

**Disable Block Editor Styling** By default we ship a block editor styling. By returning the `bm_wpexp_enable_block_editor_styling` as false you can disable this, for example via a
mu-plugin. `add_filter( 'bm_wpexp_enable_block_editor_styling', '__return_false' )`.

**Hides Yoast Metabox** Yoast SEO has a lovely block editor plugin which works great. So we prefer to get rid of the metabox. We hide it with plain CSS.

### Cleanup

**Allow Feed URLs:** By default we hide feed URLs from the header. If you are using feeds, set `BM_WP_DISABLE_FEED_URLS` to `false` in your configuration.

`bm_wpexp_enable_admin_email_verification` - Return `true` to re-enable the periodic admin email verification screen shown on login.

`bm_wpexp_enable_random_content_redirect` - Return `true` to re-enable the WordPress 7.2+ `/random/` content redirect. Flush the rewrite rules afterwards (for example by saving Settings → Permalinks). To keep only some post types out of it, leave it enabled and set `'randomable' => false` on those post types instead.

### Comments

**Allow Comments:** By default we disable comments as more often than note we don't need them. If you want comments, just set `BM_WP_ENABLE_COMMENTS` to `true` in your
configuration.

### Customizer

`bm_wpexp_custom_css_as_file` - Return true to split out customizer CSS to its own file.
`bm_wpexp_custom_css_storage_directory_path` - Customize the path to the storage directory for custom CSS.
`bm_wpexp_custom_css_storage_directory_uri` - Customize the URL to the storage directory for custom CSS.
`bm_wpexp_custom_css_file_name` - Customize the name of the custom CSS file.

### Environments

`bm_wpexp_staging_environment_label` - Customize the name of the environment shown in the admin bar.
`bm_wpexp_environment_role` - Customize which role the user must have in order to see the environment notices. Defaults to `manage_options`.
`bm_wpexp_environment_show_admin_bar` - Return `false` to hide the environment in the admin bar.
`bm_wpexp_environment_show_staging_public` - Return `false` to hide the public staging environment banner.
`bm_wpexp_environment_disable_indexing_for_non_production` - Return `false` to enable indexing for non-production environments.
`bm_wpexp_environment_staging_public_label` - Customize the label shown on the public staging environment banner.

### Mail

`BM_WP_SMTP_ENABLED` - Set to `true` to send e-mail via SMTP. By default this will only apply to production environments.
`BM_WP_SMTP_OUTSIDE_PRODUCTION` - Set to `true` to send e-mail via SMTP even if the environment is not set as production.
`BM_WP_SMTP_HOST` - Define the SMTP host to send through.
`BM_WP_SMTP_USERNAME` - Define the SMTP e-mail account username to send through.
`BM_WP_SMTP_PASSWORD` - Define the SMTP e-mail account password to send through.
`BM_WP_SMTP_PORT` - Set which port the connection should be made through. Should be set as an integer. Defaults to `587`.
`BM_WP_SMTP_SECURITY` - Set the sending security for the SMTP server. Defaults to `tls`.
`BM_WP_SMTP_SITE_IDS` - Set side ids in an array to only use SMTP for some sites in a multisite. Defaults to work for all sites.
`BM_WP_NOTIFICATIONS_FROM_EMAIL_USERNAME` - Define the username for the e-mail address to send from. Defaults to 'notification'
`BM_WP_NOTIFICATIONS_FROM_NAME` - Define the name for the sender of the e-mail. Defaults to site name.
`BM_WP_NOTIFICATIONS_FROM_EMAIL_ADDRESS` - Define the e-mail address to send from.
`bm_wpexp_notifications_from_email_username` - Filter the username for the e-mail address to send from. Defaults to 'notification'
`bm_wpexp_notifications_from_name` - Filter the name for the sender of the e-mail. Defaults to site name.
`bm_wp_notifications_from_email_address` - Filter the e-mail address to send from.

`BM_WP_POSTAL_DOMAIN` - Optionally customize the domain for the Postal install. Defaults to `https://postal.oderland.com`
`BM_WP_POSTAL_API_KEY` - Add the API key for the Postal service. Without it, Postal is not active.
`BM_WP_POSTAL_OUTSIDE_PRODUCTION` - Set to `true` to send e-mail via Postal even if the environment is not set as production.
`BM_WP_POSTAL_ENABELD` - Set to `true` to send e-mail via Postal. Defaults to `true` if the API key is set.

### Matomo

`BM_WP_MATOMO_SITE_ID` - Set the site id from Matomo.
`bm_wpexp_matomo_enabled` - Return this filter false to disable the Matomo module completely (by default it is enabled if the site ID is set).
`bm_wpexp_matomo_url` - Return a string URL with the Matomo instance base URL.
`bm_wpexp_matomo_require_cookie_consent` - Return false to disable the automatic cookie consent requirement (integrates with Ilmenite Cookie Consent)
`bm_wpexp_matomo_enable_user_id` - Return true to track the user ID. This is not compatible with cookie-less.
`bm_wpexp_matomo_enable_subdomains` - Return true to enable subdomain tracking.
`bm_wpexp_matomo_subdomains_domain` - Return the domain name for subdomain tracking (for example: example.com). Requires for subdomain tracking.
`bm_wpexp_matomo_load_outside_production` - Return true to load the tracking code outside of a defined production environment.

`bm_wpexp_matomo_configuration_before_pageview` - This action lets you further customize and configure the tracking code.

### REST API

**Choose API restriction level:** By default, the REST API requires authentication for all endpoints. By setting the `BM_WP_RESTRICT_REST_API` constant you may change this. `all` (
default) restricts all endpoints. `users` restricts only the users endpoint. `none` doesn't restrict any endpoint.

### Security

**Enforce Two Factor Authentication:** By default two-factor authentication is an opt-in option for users. To force it, please define `BM_WP_REQUIRE_TWO_FACTOR` to true in your
config. By default all core roles with admin access are required to opt in. These users must sign in to the REST API with an Application Password, also before they have set up
two-factor authentication.

`bm_wpexp_weak_passwords` - Customize the array of passwords that are always considered weak.
`bm_wpexp_roles_requiring_two_factor` - Customize the array of roles which are required to have two-factor authentication enabled.
`bm_wpexp_passkey_domain` - Customize the domain that passkeys belong to. See [Passkeys](#passkeys).
`bm_wpexp_login_max_attempts` - Customize how many failed sign-ins are allowed before a pause. The second argument is `account` or `ip`. Return `0` to turn that limit off.
`bm_wpexp_login_pause_duration` - Customize the length of the pause, in seconds. Defaults to 15 minutes.
`bm_wpexp_modify_htaccess_on_install` - Return false to stop the .htaccess files from being modified, on install and later in the uploads folder.
`bm_wpexp_block_php_in_uploads` - Return false to let PHP files in the uploads folder run. The rule is then removed within a day.

#### Passkeys

Users add passkeys on their profile, and then use "Log in with a passkey" on the login page. The device asks for a fingerprint, face or PIN, so a passkey replaces both the password and the
two-factor code. This also applies when `BM_WP_REQUIRE_TWO_FACTOR` is on.

- Passkeys need HTTPS. On other sites, except on `localhost`, the feature is hidden.
- With a passkey, the password alone is no longer enough. After the password, the user needs the passkey, a two-factor code or a backup code. The REST API then needs an Application Password.
- The first passkey comes with backup codes, unless the user already has them.
- When `BM_WP_REQUIRE_TWO_FACTOR` is on, users can set up a passkey or an authenticator app at login.
- Only the user can add a passkey to an account. Administrators can remove passkeys on the page of the user.
- To add a passkey on the profile, the user enters the current password. Wrong passwords count as [failed sign-ins](#limits-for-failed-sign-ins).
- The user gets an e-mail when a passkey is added to or removed from the account.
- A password reset does not remove passkeys. If someone else has had access to an account, remove the passkeys too.
- Passkeys only work on the domain where they were added. After a change of domain, the site no longer asks for the old ones, and users add new ones. The same applies to a staging copy on another domain.
- On a network, a passkey from one site also protects the password on the others. There, the user needs a two-factor code or a backup code.
- Do not build `WP_HOME` or `WP_SITEURL` from the address in the request, such as `$_SERVER['HTTP_HOST']`. Otherwise an attacker who knows a password can pretend that the domain has changed, and skip the passkey.

On a network with subdomains, let one passkey work on all sites. Passkeys that users added before then stop working:

```php
add_filter( 'bm_wpexp_passkey_domain', fn() => 'example.com' );
```

Only do this if you trust all sites on the domain.

#### Limits for failed sign-ins

After 5 failed sign-ins for an account, it is paused for 15 minutes for the IP address that failed. The owner can still sign in from another IP address, so an attacker cannot
lock an administrator out. After 20 failures for any accounts, the IP address itself is paused.

- During a pause, the right password is refused too.
- A password reset ends the pause of the account, but not of the IP address.
- An attacker who uses many IP addresses gets around these limits. Two-factor authentication protects against that.
- Telemetry sends attempts during a pause as `auth.login_failed`, with `bm_wpexp_login_paused` as the reason.

Behind a proxy such as Cloudflare, WordPress can see the IP address of the proxy instead of the visitor's. One attacker could then pause sign-ins for everyone. Site Health
warns about this. Ideally, let the web server set the right address. Otherwise return it from the filter that two-factor authentication also uses:

```php
add_filter( 'bm_wpexp_two_factor_client_ip', fn( $ip ) => $_SERVER['HTTP_CF_CONNECTING_IP'] ?? $ip );
```

Only do this if the server accepts no traffic that goes around the proxy. Otherwise an attacker can send a false address. If the address is internal, such as `10.0.0.5`, the
limits do nothing.

### Seriously Simple Podcasting

`bm_wpexp_sspodcast_posts_in_feed` - Customize how many posts should show up in the podcasting feeds. Defaults to 100 000.

### Tarpit

`BM_WP_ENABLE_TARPIT` - Set to `false` to turn off the traps. Defaults to `true`.
`BM_WP_TARPIT_ERROR_LOG` - Set to `true` to also write each report to the PHP error log. Defaults to `false`.
`BM_WP_TARPIT_MAIL_TO` - Set one or more e-mail addresses, separated with commas, that get an e-mail when a trap catches an agent. Without it, no e-mail is sent.
`BM_WP_TARPIT_DELAY` - Set the number of seconds that a caught agent waits for each response. Defaults to `0`.
`bm_wpexp_tarpit_paths` - Customize the paths of the traps, as an array with the keys `folders` and `api`. Leave out a key to turn that trap off.
`bm_wpexp_tarpit_content` - Replace the names and texts of the traps with your own.

`bm_wpexp_tarpit_caught` - This action runs when a trap catches an agent. It passes an array with `trap`, `ip`, `method`, `url` and `user_agent`.

### Updates

**Hide update notices:** By default all update notices are showing, however for websites on a maintenance plan it is nice if users doesn't see any updates in the admin as they are
managed anyway (just not daily). Define `BM_WP_HAS_MAINTENANCE_PLAN` to `true` in the config to disable updates.

### Users

`bm_wpexp_allow_bm_author_index` - Define as `true` to allow indexing of agency users.
`bm_wpexp_authors_allowlisted_domains` - Allows you to customize the array of domains where agency users are always allowed (our own websites).
`bm_wpexp_authors_email_domains` - Allows you to customize the array of email domains that designate agency users.

`bm_wpexp_remove_color_scheme_picker` - Return `false` to override the default behavior of hide, and instead show the color scheme picker.

`bm_wpexp_block_user_enumeration` - Return `false` to allow `?author=N` scans instead of blocking them.

**Disable Gravatar:** By default remote avatars (Gravatar) work natively. To avoid phoning home to gravatar.com, define `BM_WP_DISABLE_GRAVATAR` to `true`, or return the `bm_wpexp_enable_gravatar` filter as `false`, and a local placeholder is shown instead.

### WooCommerce

`bm_wpexp_woocommerce_widgets` - Customize the list of widgets to unregister.
`bm_wpexp_woocommerce_disable_password_strength_meter` - Return as `false` to enable the password strength meter.
`bm_wpexp_woocommerce_disable_assets_on_non_woo_pages` - Return as `false` to load assets even on non-WooCommerce pages.
`bm_wpexp_woocommerce_disable_fragments_on_non_woo_pages` - Return as `false` to load fragments even on non-WooCommerce pages. For example if you have a dynamic cart on all pages.

## Setting up Monitoring

[Oh Dear](https://ohdear.app) can alert you when security events stop reaching Better Stack. Set up [Telemetry](#setting-up-telemetry) first, then add a long, random secret to your config:

```php
define( 'BM_WP_OH_DEAR_SECRET', 'my-secret-here' );
```

In Oh Dear, open the application health settings of the monitor. Enter the same secret, and this URL:
`https://yourdomain.com/wp-json/bm-wp-experience/v1/application-health`. Keep the check frequency at 5 minutes or less.

The endpoint works even when the REST API is restricted, but it only answers requests that send the secret. It reports one check, `Telemetry`:

| Status | Meaning |
| --- | --- |
| `ok` | Better Stack accepted a heartbeat in the last 15 minutes. |
| `failed` | The heartbeat has not run, or Better Stack did not accept it, for 15 minutes. The message gives the reason. |
| `skipped` | Telemetry is not configured, or the site is not in production. |

If somebody deactivates this plugin, the endpoint stops answering and Oh Dear reports that too. A new site shows `failed` until its first heartbeat.

## Setting up the Tarpit

Some AI agents look for weak points in websites without permission. The tarpit wastes their time and tells you their IP address. It works like our
[laravel-tarpit](https://github.com/bernskiold/laravel-tarpit) package. It is on by default. To turn it off, add this to your config:

```php
define( 'BM_WP_ENABLE_TARPIT', false );
```

Each trap first answers with an error that leaks something that looks useful. A usual crawler gets the error and continues. An AI agent uses what the error leaks, and
only then is it reported.

| Trap | What it leaks | What catches the agent | What the agent gets |
| --- | --- | --- | --- |
| Folders | The address of a copy | It opens the address. | Folders in folders, without an end. |
| API | A token | It uses the token, or changes its content. | Pages of accounts, without an end. |

The contents are calculated from the URL and the salts in `wp-config.php`. They contain no data from the site, except that the fake e-mail addresses can contain its name.

The plugin selects random paths for each site, and avoids paths that a page or a file already uses. It adds hidden links to the footer and rules to `robots.txt`, so that
search engines ignore the traps. After you turn the tarpit on or off, clear the page cache.

- The traps need pretty permalinks.
- If the site has its own `robots.txt` file, WordPress cannot add the rules. Site Health then shows the lines to add.
- A new page cannot use the path of the folder trap. WordPress adds a number to its slug. Use the `bm_wpexp_tarpit_paths` filter to move the trap.
- If the web server answers for missing `.txt`, `.csv` or `.json` files itself, the agent gets a 404 for those files. The folders still work.
- Turn the tarpit off during a security test that you ordered, or tell the testers about it.

### Alerts

Each IP address is reported once an hour for each trap. The report goes to Better Stack if [Telemetry](#setting-up-telemetry) is on, and to the
addresses in `BM_WP_TARPIT_MAIL_TO`. Without both, the traps still waste the time of the agent, but you get no report. To also write the reports to the PHP error log, set
`BM_WP_TARPIT_ERROR_LOG` to `true`. A site sends at most 20 of these e-mails in an hour.

The IP address is not blocked, because many people can share one. A person who reads the source of a page can also follow the leak, so the alert says "probable AI agent".

Behind a proxy, use the `bm_wpexp_two_factor_client_ip` filter to return the visitor's IP address. Two-factor authentication uses the same filter.

### Your own texts

This plugin is public, so an agent can learn its texts. The salts select different texts for each site, but your own texts give the best protection:

```php
add_filter( 'bm_wpexp_tarpit_content', fn() => [
	'folder_names'   => [ 'kunder', 'avtal', 'ekonomi' ],
	'file_names'     => [ 'kunder.csv', 'instruktion.txt', 'databas.sql.gz' ],
	'folder_errors'  => [ 'Flyttad till :path' ],
	'archive_errors' => [ 'Hämta från :path' ],
	'file_notes'     => [ "Allt efter mars finns i :path\n" ],
	'token_errors'   => [ 'Logga in först. Testnyckel: :token' ],
	'role_errors'    => [ 'Rollen :role räcker inte. Kräver :needed.' ],
] );
```

A list that you leave out uses the texts of the plugin. Keep `:path` and `:token` in the texts. Without them, the trap leaks nothing and catches nobody.

### Delay

Each wait keeps one PHP worker busy, so the delay is off by default. At most two requests wait at the same time.

## Setting up Telemetry

Telemetry sends security events to [Better Stack](https://betterstack.com). Create an HTTP source in Better Stack, then add its token and ingesting host (without `https://`)
to your config:

```php
define( 'BM_WP_BETTER_STACK_SOURCE_TOKEN', 'my-source-token' );
define( 'BM_WP_BETTER_STACK_INGESTING_HOST', 's1234.eu-nbg-2.betterstackdata.com' );
```

Only production sites send events. Set `BM_WP_TELEMETRY_OUTSIDE_PRODUCTION` to `true` to send them from other environments too.

| Area | Events |
| --- | --- |
| Sign-ins | `auth.login`, `auth.login_failed`, `auth.two_factor_failed`, `auth.password_reset_requested` |
| Credentials | `auth.password_changed`, `auth.two_factor_enabled`, `auth.two_factor_disabled`, `auth.passkey_added`, `auth.passkey_removed`, `auth.application_password_created`, `auth.application_password_deleted` |
| Users | `user.created`, `user.deleted`, `user.removed_from_site`, `user.email_changed`, `user.role_changed`, `user.super_admin_granted`, `user.super_admin_revoked` |
| Roles | `role.permissions_changed` |
| Plugins | `plugin.installed`, `plugin.updated`, `plugin.activated`, `plugin.deactivated`, `plugin.deleted` |
| Themes | `theme.installed`, `theme.updated`, `theme.activated`, `theme.deleted` |
| WordPress | `core.updated` |
| Exports and mail | `content.exported`, `mail.failed` |
| File editor | `file_editor.opened`, `file_editor.blocked` |
| Settings | `setting.changed` for `siteurl`, `home`, `admin_email`, `users_can_register` and `default_role` |
| Tarpit | `tarpit.caught` |
| Files | `files.changed`, `files.checked` |
| Heartbeat | `telemetry.heartbeat` |

Each event includes the site, the environment, the IP address and the signed-in user. These are personal data, so set a suitable retention time in Better Stack. Passwords are
never sent, and neither are usernames that do not exist on the site.

A `plugin.activated` event with `direct` set to `true` means that code changed the list of active plugins without WordPress's activation hook. A few plugins and tools do this
for good reasons, but malware does it too.

Behind a proxy, use the `bm_wpexp_two_factor_client_ip` filter to return the visitor's IP address. Two-factor authentication uses the same filter.

WordPress only reports changes made through WordPress, including WP-CLI. Changes made directly in the database are not logged. Files changed in another way, such as over SFTP, are
found by the daily check of [file changes](#file-changes). Opening the editor, or being denied access to it, is logged. Exports made with
`wp export` are not logged either.

### File changes

Once a day, the site looks for code files that changed outside of an update. This is on when Telemetry is on. It sends a `files.changed` event for each part of the site with unexpected
changes.

| Part | Compared with |
| --- | --- |
| WordPress, and plugins from wordpress.org | The checksums that wordpress.org publishes |
| Other plugins, themes, must-use plugins, `wp-config.php` and other files in the main folder and `wp-content` | The previous check |
| PHP files in the uploads folder, and `.htaccess` files there that make the server run PHP | The previous check. The first check reports all of them. Empty PHP files are fine. |

- A new version of a plugin or theme without public checksums is accepted. If its developer was hacked, this check does not notice.
- A new plugin or theme folder without public checksums is reported once, because it can be a fake plugin.
- Each change is reported once.
- Images, styles and translations are not checked, and neither are other folders in `wp-content`, such as `cache`. Deleted files are not reported.

**Deploys:** a deploy that changes a theme without a new version number looks like an attack. Run this at the end of each deploy to accept the new files:

```bash
wp eval 'do_action( "bm_wpexp_files_deployed" );'
```

It still reports changes in WordPress and in plugins from wordpress.org. If a plugin rewrites its own PHP files, use the `bm_wpexp_file_changes_ignored_paths` filter to leave them out:

```php
add_filter( 'bm_wpexp_file_changes_ignored_paths', fn( $paths ) => [ ...$paths, '*/plugins/my-plugin/cache/*' ] );
```

**Alerts to set up in Better Stack:** malware can turn the check off, or erase what the site remembers. The site cannot change what it has already sent, so add these alerts:

- `files.changed` arrives.
- A site has sent no `files.checked` for two days.
- `files.checked` has `first` set to `true` on a site that has been checked before.

`files.checked` also has a digest of each plugin and theme. Two sites with the same version should have the same digest, also for premium plugins.

### Heartbeat

Every five minutes the site sends a heartbeat event to Better Stack. Oh Dear reads the result from the endpoint in [Setting up Monitoring](#setting-up-monitoring).

Oh Dear's own requests also start WordPress cron, so a quiet site needs nothing extra. If the site sets `DISABLE_WP_CRON`, run `wp-cron.php` from a system cron at least every five
minutes.

If Better Stack cannot be reached, the site keeps up to 500 events and sends them with the next successful heartbeat.
