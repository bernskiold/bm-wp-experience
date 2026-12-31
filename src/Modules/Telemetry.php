<?php
/**
 * Telemetry
 *
 * Sends security-relevant events to Better Stack at the end of the request
 * they happen in. A recurring heartbeat event goes the same way, and its result
 * is saved. Oh Dear reads that result from the application health endpoint, and
 * alerts when cron, the delivery or this plugin stops working.
 */

namespace Bernskiold\WP\Experience\Modules;

use Bernskiold\WP\Experience\Modules\Security\Passkeys;
use Bernskiold\WP\Experience\Modules\Security\TwoFactorAuthentication;
use Plugin_Upgrader;
use Theme_Upgrader;
use WP_Error;
use WP_Theme;
use WP_Upgrader;
use WP_User;

class Telemetry extends Module {

	public const HEARTBEAT_HOOK = 'bm_wpexp_telemetry_heartbeat';

	/**
	 * Events that Better Stack has not accepted yet. The heartbeat retries them.
	 */
	public const QUEUE_OPTION = 'bm_wpexp_telemetry_queue';

	/**
	 * Result of the last heartbeat.
	 */
	public const HEARTBEAT_OPTION = 'bm_wpexp_telemetry_last_heartbeat';

	/**
	 * Three missed heartbeats.
	 */
	protected const MAX_HEARTBEAT_AGE = 15 * MINUTE_IN_SECONDS;

	protected const HEARTBEAT_SCHEDULE = 'bm_wpexp_five_minutes';
	protected const MAX_QUEUED_EVENTS  = 500;
	protected const WATCHED_OPTIONS    = [ 'siteurl', 'home', 'admin_email', 'users_can_register', 'default_role' ];

	/**
	 * Permissions that let a role take over the site.
	 */
	protected const ELEVATED_PERMISSIONS = [ 'manage_options', 'create_users', 'edit_users', 'promote_users', 'install_plugins', 'activate_plugins', 'edit_plugins', 'edit_themes', 'unfiltered_upload' ];

	/**
	 * Events recorded during this request.
	 */
	protected static array $events = [];

	/**
	 * Role and active plugin lists that this request changed, with their first
	 * and latest value. Plugins such as WooCommerce write the roles once per
	 * permission, so only the net change is logged.
	 */
	protected static array $changed_lists = [];

	public static function hooks(): void {
		if ( ! self::is_enabled() ) {
			return;
		}

		// Two-factor stops the request at priority 2 and 3, so this only runs
		// for sign-ins that are complete.
		add_action( 'wp_login', [ self::class, 'log_login' ], 10, 2 );
		add_action( 'bm_wpexp_two_factor_login', [ self::class, 'log_two_factor_login' ] );
		add_action( 'wp_login_failed', [ self::class, 'log_failed_login' ], 10, 2 );
		add_action( 'application_password_failed_authentication', [ self::class, 'log_failed_application_password' ] );
		add_action( 'bm_wpexp_two_factor_login_failed', [ self::class, 'log_failed_two_factor' ], 10, 2 );
		add_action( 'wp_create_application_password', [ self::class, 'log_application_password' ], 10, 2 );
		add_action( 'wp_delete_application_password', [ self::class, 'log_deleted_application_password' ], 10, 2 );
		add_action( 'bm_wpexp_two_factor_status_changed', [ self::class, 'log_two_factor_status' ], 10, 2 );
		add_action( 'bm_wpexp_passkey_added', [ self::class, 'log_new_passkey' ], 10, 2 );
		add_action( 'bm_wpexp_passkey_removed', [ self::class, 'log_removed_passkey' ], 10, 2 );
		add_action( 'retrieve_password', [ self::class, 'log_password_reset_request' ] );
		add_action( 'wp_set_password', [ self::class, 'log_changed_password' ], 10, 3 );

		add_action( 'user_register', [ self::class, 'log_new_user' ] );
		add_action( 'profile_update', [ self::class, 'log_changed_email' ], 10, 2 );
		add_action( 'deleted_user', [ self::class, 'log_deleted_user' ], 10, 3 );
		add_action( 'remove_user_from_blog', [ self::class, 'log_removed_user' ], 10, 2 );
		add_action( 'add_user_meta', [ self::class, 'log_first_roles' ], 10, 3 );
		add_action( 'update_user_meta', [ self::class, 'log_changed_roles' ], 10, 4 );
		add_action( 'granted_super_admin', [ self::class, 'log_super_admin_granted' ] );
		add_action( 'revoked_super_admin', [ self::class, 'log_super_admin_revoked' ] );

		add_action( 'upgrader_process_complete', [ self::class, 'log_install' ], 10, 2 );
		add_filter( 'upgrader_install_package_result', [ self::class, 'log_update' ], PHP_INT_MAX, 2 );
		add_action( '_core_updated_successfully', [ self::class, 'log_core_update' ] );
		add_action( 'activated_plugin', [ self::class, 'log_activated_plugin' ], 10, 2 );
		add_action( 'deactivated_plugin', [ self::class, 'log_deactivated_plugin' ], 10, 2 );
		add_action( 'deleted_plugin', [ self::class, 'log_deleted_plugin' ], 10, 2 );
		add_action( 'switch_theme', [ self::class, 'log_switched_theme' ], 10, 3 );
		add_action( 'deleted_theme', [ self::class, 'log_deleted_theme' ], 10, 2 );

		add_action( 'load-plugin-editor.php', [ self::class, 'log_file_editor' ] );
		add_action( 'load-theme-editor.php', [ self::class, 'log_file_editor' ] );
		add_action( 'admin_page_access_denied', [ self::class, 'log_blocked_file_editor' ] );

		foreach ( self::WATCHED_OPTIONS as $option ) {
			add_action( "update_option_{$option}", [ self::class, 'log_changed_option' ], 10, 3 );
		}

		add_action( 'updated_option', [ self::class, 'track_changed_list' ], 10, 3 );
		add_action( 'update_site_option_active_sitewide_plugins', [ self::class, 'track_network_plugins' ], 10, 3 );
		add_action( 'export_wp', [ self::class, 'log_export' ] );
		add_action( 'wp_mail_failed', [ self::class, 'log_failed_mail' ] );

		add_action( 'bm_wpexp_tarpit_caught', [ self::class, 'log_caught_agent' ] );
		add_action( 'bm_wpexp_files_changed', [ self::class, 'log_changed_files' ] );
		add_action( 'bm_wpexp_files_checked', [ self::class, 'log_checked_files' ] );

		add_action( 'shutdown', [ self::class, 'flush' ], PHP_INT_MAX );

		add_filter( 'cron_schedules', [ self::class, 'add_heartbeat_schedule' ] );
		add_action( 'init', [ self::class, 'schedule_heartbeat' ] );
		add_action( self::HEARTBEAT_HOOK, [ self::class, 'send_heartbeat' ] );
		register_deactivation_hook( BM_WP_EXPERIENCE_FILE_PATH, [ self::class, 'unschedule_heartbeat' ] );
	}

	/**
	 * By default only production sends events, so that a staging copy with the
	 * same configuration does not add to the production logs.
	 */
	public static function is_enabled(): bool {
		if ( ! self::get_source_token() || ! self::get_ingesting_host() ) {
			return false;
		}

		return 'production' === wp_get_environment_type() || ( defined( 'BM_WP_TELEMETRY_OUTSIDE_PRODUCTION' ) && true === BM_WP_TELEMETRY_OUTSIDE_PRODUCTION );
	}

	protected static function get_source_token(): ?string {
		return defined( 'BM_WP_BETTER_STACK_SOURCE_TOKEN' ) ? BM_WP_BETTER_STACK_SOURCE_TOKEN : null;
	}

	protected static function get_ingesting_host(): ?string {
		return defined( 'BM_WP_BETTER_STACK_INGESTING_HOST' ) ? BM_WP_BETTER_STACK_INGESTING_HOST : null;
	}

	// ---------------------------------------------------------------------
	// Sign-ins.
	// ---------------------------------------------------------------------

	public static function log_login( string $username, WP_User $user ): void {
		$passkey = Passkeys::has_signed_in( $user->ID );

		self::record( 'auth.login', "{$user->user_login} logged in" . ( $passkey ? ' with a passkey' : '' ), [
			'target_user' => self::describe_user( $user ),
			'two_factor'  => $passkey,
			'passkey'     => $passkey,
		] );
	}

	public static function log_two_factor_login( int $user_id ): void {
		$user = self::describe_user( get_userdata( $user_id ) );

		self::record( 'auth.login', "{$user['login']} logged in", [
			'target_user' => $user,
			'two_factor'  => true,
			'passkey'     => false,
		] );
	}

	public static function log_failed_login( string $username, ?WP_Error $error = null ): void {
		$user = get_user_by( 'login', $username ) ?: get_user_by( 'email', $username );

		// People sometimes type their password in the username field, so an
		// unknown username is never sent.
		$context = [
			'target_user' => self::describe_user( $user ),
			'reason'      => $error ? $error->get_error_code() : null,
		];

		// A REST request determines the user twice, and so fails twice.
		if ( self::$events && $context === end( self::$events )['context'] ) {
			return;
		}

		self::record( 'auth.login_failed', $user ? "Failed login for {$user->user_login}" : 'Failed login for an unknown username', $context, 'warning' );
	}

	/**
	 * Only for accounts that need two-factor, which never reach
	 * wp_login_failed. For others, the REST API tries the account password
	 * next, which may succeed.
	 */
	public static function log_failed_application_password( WP_Error $error ): void {
		$username = (string) ( $_SERVER['PHP_AUTH_USER'] ?? '' );
		$user     = get_user_by( 'login', $username ) ?: get_user_by( 'email', $username );

		if ( $user && TwoFactorAuthentication::needs_second_step( $user->ID ) ) {
			self::log_failed_login( $username, $error );
		}
	}

	/**
	 * @param string $result 'invalid' or 'locked'.
	 */
	public static function log_failed_two_factor( int $user_id, string $result ): void {
		$user = self::describe_user( get_userdata( $user_id ) );

		self::record( 'auth.two_factor_failed', "Failed two-factor code for {$user['login']}", [
			'target_user' => $user,
			'reason'      => $result,
		], 'warning' );
	}

	/**
	 * The hook also passes the password itself, which must never be sent.
	 */
	public static function log_application_password( int $user_id, array $item ): void {
		$user = self::describe_user( get_userdata( $user_id ) );

		self::record( 'auth.application_password_created', "New application password for {$user['login']}", [
			'target_user' => $user,
			'name'        => $item['name'],
			'uuid'        => $item['uuid'],
		], 'warning' );
	}

	public static function log_deleted_application_password( int $user_id, array $item ): void {
		$user = self::describe_user( get_userdata( $user_id ) );

		self::record( 'auth.application_password_deleted', "Application password deleted for {$user['login']}", [
			'target_user' => $user,
			'name'        => $item['name'],
			'uuid'        => $item['uuid'],
		] );
	}

	public static function log_two_factor_status( int $user_id, bool $enabled ): void {
		$user   = self::describe_user( get_userdata( $user_id ) );
		$status = $enabled ? 'enabled' : 'disabled';

		self::record( "auth.two_factor_{$status}", "Two-factor {$status} for {$user['login']}", [ 'target_user' => $user ], $enabled ? 'info' : 'warning' );
	}

	public static function log_new_passkey( int $user_id, string $name ): void {
		$user = self::describe_user( get_userdata( $user_id ) );

		self::record( 'auth.passkey_added', "New passkey for {$user['login']}", [
			'target_user' => $user,
			'name'        => $name,
		], 'warning' );
	}

	public static function log_removed_passkey( int $user_id, string $name ): void {
		$user = self::describe_user( get_userdata( $user_id ) );

		self::record( 'auth.passkey_removed', "Passkey removed for {$user['login']}", [
			'target_user' => $user,
			'name'        => $name,
		] );
	}

	public static function log_password_reset_request( string $username ): void {
		self::record( 'auth.password_reset_requested', "Password reset requested for {$username}", [
			'target_user' => self::describe_user( get_user_by( 'login', $username ) ),
		] );
	}

	/**
	 * Core also calls this for a new user, and when it re-hashes an unchanged
	 * password at login. The stored hash then already matches the password.
	 */
	public static function log_changed_password( string $password, int $user_id, WP_User $old_user ): void {
		if ( wp_check_password( $password, $old_user->user_pass, $user_id ) ) {
			return;
		}

		self::record( 'auth.password_changed', "Password changed for {$old_user->user_login}", [
			'target_user' => self::describe_user( $old_user ),
		], 'warning' );
	}

	// ---------------------------------------------------------------------
	// Users and roles.
	// ---------------------------------------------------------------------

	public static function log_new_user( int $user_id ): void {
		$user = self::describe_user( get_userdata( $user_id ) );

		self::record( 'user.created', "New user {$user['login']}", [ 'target_user' => $user ] );
	}

	/**
	 * The addresses themselves are left out.
	 */
	public static function log_changed_email( int $user_id, WP_User $old_user ): void {
		$user = get_userdata( $user_id );

		if ( $user && $user->user_email !== $old_user->user_email ) {
			self::record( 'user.email_changed', "Email address of {$user->user_login} changed", [ 'target_user' => self::describe_user( $user ) ], 'warning' );
		}
	}

	/**
	 * @param int|null $reassign User who takes over the content.
	 */
	public static function log_deleted_user( int $user_id, $reassign, WP_User $user ): void {
		self::record( 'user.deleted', "User {$user->user_login} deleted", [ 'target_user' => self::describe_user( $user ) ], 'warning' );
	}

	public static function log_removed_user( int $user_id, int $site_id ): void {
		$user = self::describe_user( get_userdata( $user_id ) );

		self::record( 'user.removed_from_site', "{$user['login']} removed from site {$site_id}", [
			'target_user' => $user,
			'site_id'     => $site_id,
		] );
	}

	/**
	 * @param mixed $value
	 */
	public static function log_first_roles( int $user_id, string $meta_key, $value ): void {
		self::log_role_change( $user_id, $meta_key, [], $value );
	}

	/**
	 * Runs before the change is saved, so the old roles can still be read.
	 *
	 * @param mixed $value
	 */
	public static function log_changed_roles( int $meta_id, int $user_id, string $meta_key, $value ): void {
		self::log_role_change( $user_id, $meta_key, get_user_meta( $user_id, $meta_key, true ), $value );
	}

	/**
	 * Roles are read from the stored capabilities. The role hooks in core
	 * overlap, and miss capabilities that are written directly.
	 *
	 * @param mixed $old
	 * @param mixed $new
	 */
	protected static function log_role_change( int $user_id, string $meta_key, $old, $new ): void {
		global $wpdb;

		if ( ! preg_match( '/^' . preg_quote( $wpdb->base_prefix, '/' ) . '(\d+_)?capabilities$/', $meta_key ) ) {
			return;
		}

		$old = array_keys( array_filter( (array) $old ) );
		$new = array_keys( array_filter( (array) $new ) );

		if ( $old === $new ) {
			return;
		}

		$user        = self::describe_user( get_userdata( $user_id ) );
		$is_elevated = in_array( 'administrator', array_diff( $new, $old ), true );

		self::record( 'user.role_changed', sprintf( 'Role of %s changed from %s to %s', $user['login'], implode( ', ', $old ) ?: 'none', implode( ', ', $new ) ?: 'none' ), [
			'target_user' => $user,
			'old'         => $old,
			'new'         => $new,
		], $is_elevated ? 'warning' : 'info' );
	}

	public static function log_super_admin_granted( int $user_id ): void {
		$user = self::describe_user( get_userdata( $user_id ) );

		self::record( 'user.super_admin_granted', "{$user['login']} became a super admin", [ 'target_user' => $user ], 'warning' );
	}

	public static function log_super_admin_revoked( int $user_id ): void {
		$user = self::describe_user( get_userdata( $user_id ) );

		self::record( 'user.super_admin_revoked', "{$user['login']} is no longer a super admin", [ 'target_user' => $user ] );
	}

	// ---------------------------------------------------------------------
	// Plugins and themes.
	// ---------------------------------------------------------------------

	public static function log_install( WP_Upgrader $upgrader, array $hook_extra ): void {
		if ( 'install' !== ( $hook_extra['action'] ?? '' ) ) {
			return;
		}

		// The hook also runs after a failed install, which has no destination.
		if ( $upgrader instanceof Plugin_Upgrader && $upgrader->plugin_info() ) {
			self::record( 'plugin.installed', "Plugin {$upgrader->plugin_info()} installed", [ 'plugin' => $upgrader->plugin_info() ] );
		} elseif ( $upgrader instanceof Theme_Upgrader && ! empty( $upgrader->result['destination_name'] ) ) {
			self::record( 'theme.installed', "Theme {$upgrader->result['destination_name']} installed", [ 'theme' => $upgrader->result['destination_name'] ] );
		}
	}

	/**
	 * Runs once per package, also in bulk and automatic updates, and knows
	 * whether that package succeeded.
	 *
	 * @param array|WP_Error $result
	 *
	 * @return array|WP_Error
	 */
	public static function log_update( $result, array $hook_extra ) {
		foreach ( [ 'plugin', 'theme' ] as $type ) {
			if ( ! empty( $hook_extra[ $type ] ) && ! is_wp_error( $result ) ) {
				self::record( "{$type}.updated", ucfirst( $type ) . " {$hook_extra[ $type ]} updated", [ $type => $hook_extra[ $type ] ] );
			}
		}

		return $result;
	}

	public static function log_core_update( string $version ): void {
		self::record( 'core.updated', "WordPress updated to {$version}", [ 'version' => $version ] );
	}

	public static function log_activated_plugin( string $plugin, bool $network_wide ): void {
		self::record( 'plugin.activated', "Plugin {$plugin} activated", [
			'plugin'       => $plugin,
			'network_wide' => $network_wide,
		] );
	}

	public static function log_deactivated_plugin( string $plugin, bool $network_wide ): void {
		self::record( 'plugin.deactivated', "Plugin {$plugin} deactivated", [
			'plugin'       => $plugin,
			'network_wide' => $network_wide,
		], plugin_basename( BM_WP_EXPERIENCE_FILE_PATH ) === $plugin ? 'warning' : 'info' );
	}

	public static function log_deleted_plugin( string $plugin, bool $deleted ): void {
		if ( $deleted ) {
			self::record( 'plugin.deleted', "Plugin {$plugin} deleted", [ 'plugin' => $plugin ] );
		}
	}

	public static function log_switched_theme( string $name, WP_Theme $theme, WP_Theme $old_theme ): void {
		self::record( 'theme.activated', "Theme {$theme->get_stylesheet()} activated", [
			'theme' => $theme->get_stylesheet(),
			'old'   => $old_theme->get_stylesheet(),
		] );
	}

	public static function log_deleted_theme( string $stylesheet, bool $deleted ): void {
		if ( $deleted ) {
			self::record( 'theme.deleted', "Theme {$stylesheet} deleted", [ 'theme' => $stylesheet ] );
		}
	}

	// ---------------------------------------------------------------------
	// File editor.
	// ---------------------------------------------------------------------

	public static function log_file_editor(): void {
		self::record( 'file_editor.opened', "File editor {$GLOBALS['pagenow']} opened", [ 'screen' => $GLOBALS['pagenow'] ], 'warning' );
	}

	public static function log_blocked_file_editor(): void {
		if ( in_array( $GLOBALS['pagenow'], [ 'plugin-editor.php', 'theme-editor.php' ], true ) ) {
			self::record( 'file_editor.blocked', "Access to file editor {$GLOBALS['pagenow']} denied", [ 'screen' => $GLOBALS['pagenow'] ], 'warning' );
		}
	}

	// ---------------------------------------------------------------------
	// Settings.
	// ---------------------------------------------------------------------

	/**
	 * @param mixed $old
	 * @param mixed $new
	 */
	public static function log_changed_option( $old, $new, string $option ): void {
		self::record( 'setting.changed', "Setting {$option} changed", [
			'setting' => $option,
			'old'     => (string) $old,
			'new'     => (string) $new,
		], 'warning' );
	}

	// ---------------------------------------------------------------------
	// Role permissions and active plugins.
	// ---------------------------------------------------------------------

	/**
	 * @param mixed $old
	 * @param mixed $new
	 */
	public static function track_changed_list( string $option, $old, $new ): void {
		global $wpdb;

		if ( 'active_plugins' === $option ) {
			self::track( 'plugins', (array) $old, (array) $new );
		} elseif ( preg_match( '/^' . preg_quote( $wpdb->base_prefix, '/' ) . '(\d+_)?user_roles$/', $option ) ) {
			self::track( 'roles', (array) $old, (array) $new );
		}
	}

	/**
	 * @param mixed $new
	 * @param mixed $old
	 */
	public static function track_network_plugins( string $option, $new, $old ): void {
		self::track( 'network_plugins', array_keys( (array) $old ), array_keys( (array) $new ) );
	}

	protected static function track( string $type, array $old, array $new ): void {
		$key = $type . get_current_blog_id();

		self::$changed_lists[ $key ] ??= [
			'type'    => $type,
			'site_id' => get_current_blog_id(),
			'old'     => $old,
		];

		self::$changed_lists[ $key ]['new'] = $new;
	}

	protected static function log_changed_lists(): void {
		$lists               = self::$changed_lists;
		self::$changed_lists = [];

		foreach ( $lists as $list ) {
			if ( 'roles' === $list['type'] ) {
				self::log_role_permissions( $list['old'], $list['new'], $list['site_id'] );
			} else {
				self::log_direct_activations( $list['old'], $list['new'], $list['site_id'], 'network_plugins' === $list['type'] );
			}
		}
	}

	protected static function log_role_permissions( array $old, array $new, int $site_id ): void {
		foreach ( array_keys( $old + $new ) as $role ) {
			$before  = array_keys( array_filter( $old[ $role ]['capabilities'] ?? [] ) );
			$after   = array_keys( array_filter( $new[ $role ]['capabilities'] ?? [] ) );
			$added   = array_values( array_diff( $after, $before ) );
			$removed = array_values( array_diff( $before, $after ) );

			if ( $added || $removed ) {
				self::record( 'role.permissions_changed', "Permissions of role {$role} changed", [
					'role'    => $role,
					'added'   => $added,
					'removed' => $removed,
					'site_id' => $site_id,
				], array_intersect( $added, self::ELEVATED_PERMISSIONS ) ? 'warning' : 'info' );
			}
		}
	}

	/**
	 * Log plugins that became active without the activation hook.
	 */
	protected static function log_direct_activations( array $old, array $new, int $site_id, bool $network_wide ): void {
		$activations = array_filter( self::$events, static fn( array $event ) => 'plugin.activated' === $event['event'] );
		$logged      = array_column( array_column( $activations, 'context' ), 'plugin' );

		foreach ( array_diff( $new, $old, $logged ) as $plugin ) {
			self::record( 'plugin.activated', "Plugin {$plugin} activated without the activation hook", [
				'plugin'       => $plugin,
				'network_wide' => $network_wide,
				'direct'       => true,
				'site_id'      => $site_id,
			], 'warning' );
		}
	}

	// ---------------------------------------------------------------------
	// Exports and mail.
	// ---------------------------------------------------------------------

	public static function log_export( array $args ): void {
		self::record( 'content.exported', 'Content exported', [ 'content' => $args['content'] ?? 'all' ], 'warning' );
	}

	/**
	 * The error data holds the whole message, and the error text can name the
	 * recipient. Neither is sent.
	 */
	public static function log_failed_mail( WP_Error $error ): void {
		self::record( 'mail.failed', 'An email could not be sent', [
			'reason' => preg_replace( '/\S+@\S+/', '[email]', $error->get_error_message() ),
		], 'warning' );
	}

	// ---------------------------------------------------------------------
	// Tarpit.
	// ---------------------------------------------------------------------

	/**
	 * Every event already has the IP address.
	 */
	public static function log_caught_agent( array $agent ): void {
		unset( $agent['ip'] );

		self::record( 'tarpit.caught', 'The tarpit caught a probable AI agent', $agent, 'warning' );
	}

	// ---------------------------------------------------------------------
	// File changes.
	// ---------------------------------------------------------------------

	public static function log_changed_files( array $change ): void {
		self::record( 'files.changed', sprintf( $change['new'] ? '%d new files in %s that cannot be verified' : '%d unexpected file changes in %s', $change['count'], $change['component'] ), $change, 'warning' );
	}

	public static function log_checked_files( array $summary ): void {
		self::record( 'files.checked', "Files checked, {$summary['changed']} unexpected changes", $summary );
	}

	// ---------------------------------------------------------------------
	// Delivery.
	// ---------------------------------------------------------------------

	protected static function record( string $event, string $message, array $context = [], string $level = 'info' ): void {
		self::$events[] = self::build_event( $event, $message, $context, $level );
	}

	protected static function build_event( string $event, string $message, array $context = [], string $level = 'info' ): array {
		// Reading the global directly: wp_get_current_user() would start a
		// second authentication when a REST sign-in fails.
		$user = $GLOBALS['current_user'] ?? null;

		return [
			'dt'          => gmdate( 'Y-m-d\TH:i:s\Z' ),
			'level'       => $level,
			'event'       => $event,
			'message'     => $message,
			'site'        => home_url(),
			'environment' => wp_get_environment_type(),
			'source'      => self::get_request_source(),
			'ip'          => TwoFactorAuthentication::get_client_ip(),
			'user'        => $user instanceof WP_User && $user->exists() ? self::describe_user( $user ) : null,
			'context'     => $context,
		];
	}

	protected static function get_request_source(): string {
		return match ( true ) {
			defined( 'WP_CLI' ) && WP_CLI             => 'cli',
			wp_doing_cron()                           => 'cron',
			defined( 'REST_REQUEST' ) && REST_REQUEST => 'rest',
			default                                   => 'web',
		};
	}

	protected static function describe_user( WP_User|false $user ): ?array {
		return $user ? [
			'id'    => $user->ID,
			'login' => $user->user_login,
		] : null;
	}

	/**
	 * Send the events of this request, after the visitor has got the response
	 * where the server supports it.
	 */
	public static function flush(): void {
		self::log_changed_lists();

		if ( ! self::$events ) {
			return;
		}

		$events       = self::$events;
		self::$events = [];

		if ( function_exists( 'fastcgi_finish_request' ) ) {
			fastcgi_finish_request();
		} elseif ( function_exists( 'litespeed_finish_request' ) ) {
			litespeed_finish_request();
		}

		$queue = (array) get_site_option( self::QUEUE_OPTION, [] );

		// Queued events mean that the last delivery failed. Leave it to the
		// heartbeat to try again, so an outage does not slow down every login.
		if ( ! $queue && null === self::deliver( $events ) ) {
			return;
		}

		update_site_option( self::QUEUE_OPTION, array_slice( array_merge( $queue, $events ), 0, self::MAX_QUEUED_EVENTS ) );
	}

	/**
	 * @return string|null Why Better Stack did not accept the events, or null if it did.
	 */
	protected static function deliver( array $events ): ?string {
		$response = wp_remote_post( 'https://' . self::get_ingesting_host(), [
			'timeout' => 5,
			'headers' => [
				'Authorization' => 'Bearer ' . self::get_source_token(),
				'Content-Type'  => 'application/json',
			],
			'body'    => wp_json_encode( $events ),
		] );

		if ( 202 === wp_remote_retrieve_response_code( $response ) ) {
			return null;
		}

		$error = is_wp_error( $response ) ? $response->get_error_message() : 'HTTP ' . wp_remote_retrieve_response_code( $response );

		error_log( 'BM WP Experience: Better Stack did not accept telemetry: ' . $error );

		return $error;
	}

	// ---------------------------------------------------------------------
	// Heartbeat.
	// ---------------------------------------------------------------------

	public static function add_heartbeat_schedule( array $schedules ): array {
		$schedules[ self::HEARTBEAT_SCHEDULE ] = [
			'interval' => 5 * MINUTE_IN_SECONDS,
			'display'  => 'Every five minutes',
		];

		return $schedules;
	}

	/**
	 * A network shares one configuration and one queue, so only its main site
	 * sends the heartbeat.
	 */
	public static function schedule_heartbeat(): void {
		if ( is_main_site() && ! wp_next_scheduled( self::HEARTBEAT_HOOK ) ) {
			wp_schedule_event( time(), self::HEARTBEAT_SCHEDULE, self::HEARTBEAT_HOOK );
		}
	}

	public static function unschedule_heartbeat(): void {
		wp_clear_scheduled_hook( self::HEARTBEAT_HOOK );
	}

	/**
	 * Send the queued events and a heartbeat event, and save the result.
	 */
	public static function send_heartbeat(): void {
		$queue = (array) get_site_option( self::QUEUE_OPTION, [] );
		$error = self::deliver( [ ...$queue, self::build_event( 'telemetry.heartbeat', 'Telemetry heartbeat' ) ] );
		$last  = (array) get_site_option( self::HEARTBEAT_OPTION, [] );

		update_site_option( self::HEARTBEAT_OPTION, [
			'ran_at'      => time(),
			'accepted_at' => null === $error ? time() : ( $last['accepted_at'] ?? 0 ),
			'error'       => $error,
		] );

		if ( null === $error && $queue ) {
			delete_site_option( self::QUEUE_OPTION );
		}
	}

	/**
	 * Telemetry as an Oh Dear check result.
	 *
	 * @return array<string, string>
	 */
	public static function get_health(): array {
		$last   = (array) get_site_option( self::HEARTBEAT_OPTION, [] );
		$oldest = time() - self::MAX_HEARTBEAT_AGE;

		[ $status, $summary, $message ] = match ( true ) {
			! self::is_enabled()                    => [ 'skipped', 'Off', 'Telemetry is not configured for this site.' ],
			( $last['ran_at'] ?? 0 ) < $oldest      => [ 'failed', 'Not running', 'The telemetry heartbeat has not run in the last 15 minutes. Check that WordPress cron works.' ],
			( $last['accepted_at'] ?? 0 ) < $oldest => [ 'failed', 'Not delivered', "Better Stack has not accepted events in the last 15 minutes: {$last['error']}" ],
			default                                 => [ 'ok', 'Delivered', 'Better Stack accepts events from this site.' ],
		};

		return [
			'name'                => 'Telemetry',
			'label'               => 'Telemetry',
			'status'              => $status,
			'shortSummary'        => $summary,
			'notificationMessage' => $message,
		];
	}
}
