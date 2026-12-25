<?php
/**
 * Telemetry
 *
 * Sends security-relevant events to Better Stack at the end of the request
 * they happen in. A recurring heartbeat event goes the same way, and Oh Dear is
 * only pinged once Better Stack has accepted it. Oh Dear therefore alerts when
 * cron, the delivery or this plugin stops working.
 */

namespace Bernskiold\WP\Experience\Modules;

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

	protected const HEARTBEAT_SCHEDULE = 'bm_wpexp_five_minutes';
	protected const MAX_QUEUED_EVENTS  = 500;
	protected const WATCHED_OPTIONS    = [ 'siteurl', 'admin_email', 'users_can_register', 'default_role' ];

	/**
	 * Events recorded during this request.
	 */
	protected static array $events = [];

	public static function hooks(): void {
		if ( ! self::is_enabled() ) {
			return;
		}

		// Two-factor stops the request at priority 2 and 3, so this only runs
		// for sign-ins that are complete.
		add_action( 'wp_login', [ self::class, 'log_login' ], 10, 2 );
		add_action( 'bm_wpexp_two_factor_login', [ self::class, 'log_two_factor_login' ] );
		add_action( 'wp_login_failed', [ self::class, 'log_failed_login' ], 10, 2 );
		add_action( 'bm_wpexp_two_factor_login_failed', [ self::class, 'log_failed_two_factor' ], 10, 2 );
		add_action( 'wp_create_application_password', [ self::class, 'log_application_password' ], 10, 2 );

		add_action( 'user_register', [ self::class, 'log_new_user' ] );
		add_action( 'add_user_meta', [ self::class, 'log_first_roles' ], 10, 3 );
		add_action( 'update_user_meta', [ self::class, 'log_changed_roles' ], 10, 4 );
		add_action( 'granted_super_admin', [ self::class, 'log_super_admin_granted' ] );
		add_action( 'revoked_super_admin', [ self::class, 'log_super_admin_revoked' ] );

		add_action( 'upgrader_process_complete', [ self::class, 'log_install' ], 10, 2 );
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

		add_action( 'shutdown', [ self::class, 'flush' ], PHP_INT_MAX );

		add_filter( 'cron_schedules', [ self::class, 'add_heartbeat_schedule' ] );
		add_action( 'init', [ self::class, 'schedule_heartbeat' ] );
		add_action( self::HEARTBEAT_HOOK, [ self::class, 'send_heartbeat' ] );
		register_deactivation_hook( BM_WP_EXPERIENCE_FILE_PATH, [ self::class, 'unschedule_heartbeat' ] );
	}

	/**
	 * By default only production sends events. A staging copy with the same
	 * configuration would otherwise keep the heartbeat alive for a broken
	 * production site.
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

	protected static function get_heartbeat_url(): ?string {
		return defined( 'BM_WP_TELEMETRY_HEARTBEAT_URL' ) ? BM_WP_TELEMETRY_HEARTBEAT_URL : null;
	}

	// ---------------------------------------------------------------------
	// Sign-ins.
	// ---------------------------------------------------------------------

	public static function log_login( string $username, WP_User $user ): void {
		self::record( 'auth.login', "{$user->user_login} logged in", [
			'target_user' => self::describe_user( $user ),
			'two_factor'  => false,
		] );
	}

	public static function log_two_factor_login( int $user_id ): void {
		$user = self::describe_user( get_userdata( $user_id ) );

		self::record( 'auth.login', "{$user['login']} logged in", [
			'target_user' => $user,
			'two_factor'  => true,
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

	// ---------------------------------------------------------------------
	// Users and roles.
	// ---------------------------------------------------------------------

	public static function log_new_user( int $user_id ): void {
		$user = self::describe_user( get_userdata( $user_id ) );

		self::record( 'user.created', "New user {$user['login']}", [ 'target_user' => $user ] );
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
		if ( ! $queue && self::deliver( $events ) ) {
			return;
		}

		update_site_option( self::QUEUE_OPTION, array_slice( array_merge( $queue, $events ), 0, self::MAX_QUEUED_EVENTS ) );
	}

	protected static function deliver( array $events ): bool {
		$response = wp_remote_post( 'https://' . self::get_ingesting_host(), [
			'timeout' => 5,
			'headers' => [
				'Authorization' => 'Bearer ' . self::get_source_token(),
				'Content-Type'  => 'application/json',
			],
			'body'    => wp_json_encode( $events ),
		] );

		if ( 202 === wp_remote_retrieve_response_code( $response ) ) {
			return true;
		}

		error_log( 'BM WP Experience: Better Stack did not accept telemetry: ' . ( is_wp_error( $response ) ? $response->get_error_message() : 'HTTP ' . wp_remote_retrieve_response_code( $response ) ) );

		return false;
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
	 * Send the queued events and a heartbeat event. Without a ping, Oh Dear
	 * alerts that events have stopped arriving.
	 */
	public static function send_heartbeat(): void {
		$queue = (array) get_site_option( self::QUEUE_OPTION, [] );

		if ( ! self::deliver( [ ...$queue, self::build_event( 'telemetry.heartbeat', 'Telemetry heartbeat' ) ] ) ) {
			return;
		}

		if ( $queue ) {
			delete_site_option( self::QUEUE_OPTION );
		}

		if ( self::get_heartbeat_url() ) {
			wp_remote_post( self::get_heartbeat_url(), [ 'timeout' => 5 ] );
		}
	}
}
