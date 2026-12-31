<?php

namespace Bernskiold\WP\Experience\Tests;

use Bernskiold\WP\Experience\Modules\Security\TwoFactorAuthentication;
use Bernskiold\WP\Experience\Modules\Telemetry;
use Bernskiold\WP\Experience\Rest\OhDear_Application_Health;
use PragmaRX\Google2FA\Google2FA;
use WP_Application_Passwords;
use WP_Error;
use WP_REST_Request;

class TelemetryTest extends TestCase {

	private const PASSWORD = 'c0rrect-h0rse-battery';

	private int $user_id;

	/**
	 * Requests sent during the test, as [ url, args ].
	 */
	private array $requests = [];

	/**
	 * Status code that the fake Better Stack answers with.
	 */
	private int $status = 202;

	public function set_up(): void {
		parent::set_up();

		// Defined here and not in the bootstrap, so that telemetry stays off
		// for the rest of the suite.
		foreach ( [
			'BM_WP_BETTER_STACK_SOURCE_TOKEN'   => 'test-token',
			'BM_WP_BETTER_STACK_INGESTING_HOST' => 'logs.example.org',
			'BM_WP_OH_DEAR_SECRET'              => 'oh-dear-secret',
		] as $name => $value ) {
			if ( ! defined( $name ) ) {
				define( $name, $value );
			}
		}

		$this->user_id = self::factory()->user->create( [
			'user_login' => 'jane',
			'user_email' => 'jane@example.org',
			'user_pass'  => self::PASSWORD,
			'role'       => 'subscriber',
		] );

		add_filter( 'pre_http_request', function ( $response, $args, $url ) {
			$this->requests[] = [ $url, $args ];

			return [
				'headers'  => [],
				'body'     => '',
				'response' => [ 'code' => str_contains( $url, 'logs.' ) ? $this->status : 200, 'message' => '' ],
				'cookies'  => [],
				'filename' => null,
			];
		}, 10, 3 );

		$_SERVER['REMOTE_ADDR'] = '192.0.2.10';

		Telemetry::hooks();
		OhDear_Application_Health::hooks();

		$GLOBALS['wp_rest_server'] = null;
	}

	public function tear_down(): void {
		$_POST    = [];
		$_REQUEST = [];

		$GLOBALS['wp_rest_server']                      = null;
		$GLOBALS['wp_rest_application_password_status'] = null;
		unset( $GLOBALS['wp']->query_vars['rest_route'] );
		ini_restore( 'error_log' );
		unset( $_SERVER['REQUEST_METHOD'], $_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW'] );

		parent::tear_down();
	}

	/**
	 * End the request and return the events it sent to Better Stack.
	 */
	private function sent_events(): array {
		Telemetry::flush();

		$events = [];

		foreach ( $this->requests as [ $url, $args ] ) {
			if ( 'https://logs.example.org' === $url ) {
				$this->assertSame( 'Bearer test-token', $args['headers']['Authorization'] );
				array_push( $events, ...json_decode( $args['body'], true ) );
			}
		}

		$this->requests = [];

		return $events;
	}

	private function urls(): array {
		return array_column( $this->requests, 0 );
	}

	private function submit_two_factor_code( string $code ): void {
		$this->intercept_redirects();
		add_action( 'bm_wpexp_before_two_factor_login_template', static function ( $template, $args ) {
			throw new Template_Exception( $template, $args );
		}, 10, 2 );
		add_filter( 'send_auth_cookies', '__return_false' );

		$_SERVER['REQUEST_METHOD'] = 'POST';
		$_POST                     = [
			'_wpnonce'                             => wp_create_nonce( TwoFactorAuthentication::LOGIN_NONCE_ACTION ),
			'two_factor_token'                     => $code,
			TwoFactorAuthentication::SESSION_FIELD => TwoFactorAuthentication::create_session( $this->user_id, TwoFactorAuthentication::SESSION_PURPOSE_LOGIN ),
		];
		$_REQUEST                  = $_POST;

		try {
			TwoFactorAuthentication::validate_login();
		} catch ( Redirect_Exception | Template_Exception $e ) {
			// Expected: both outcomes end the request.
		}
	}

	public function test_a_login_is_sent_with_the_user_and_ip(): void {
		add_filter( 'send_auth_cookies', '__return_false' );
		wp_signon( [ 'user_login' => 'jane', 'user_password' => self::PASSWORD ] );

		$events = $this->sent_events();

		$this->assertSame( [ 'auth.login' ], array_column( $events, 'event' ) );
		$this->assertSame( [ 'id' => $this->user_id, 'login' => 'jane' ], $events[0]['context']['target_user'] );
		$this->assertSame( '192.0.2.10', $events[0]['ip'] );
		$this->assertEqualsWithDelta( time(), strtotime( $events[0]['dt'] ), 5 );
	}

	public function test_two_factor_logins_and_wrong_codes_are_sent(): void {
		$secret = TwoFactorAuthentication::get_or_generate_secret_for_user( $this->user_id );
		$code   = ( new Google2FA() )->getCurrentOtp( $secret );
		update_user_meta( $this->user_id, 'bmwp_two_factor_enabled', true );

		$this->submit_two_factor_code( '000000' === $code ? '111111' : '000000' );
		$this->submit_two_factor_code( $code );

		$events = $this->sent_events();

		$this->assertSame( [ 'auth.two_factor_failed', 'auth.login' ], array_column( $events, 'event' ) );
		$this->assertTrue( $events[1]['context']['two_factor'] );
	}

	public function test_failed_logins_never_send_an_unknown_username_or_password(): void {
		wp_authenticate( 'jane@example.org', 'wr0ng-secret' );
		wp_authenticate( 'my-typed-password', 'wr0ng-secret' );

		$events = $this->sent_events();

		$this->assertSame( [ 'auth.login_failed', 'auth.login_failed' ], array_column( $events, 'event' ) );
		$this->assertSame( 'jane', $events[0]['context']['target_user']['login'] );
		$this->assertNull( $events[1]['context']['target_user'] );
		$this->assertStringNotContainsString( 'my-typed-password', wp_json_encode( $events ) );
		$this->assertStringNotContainsString( 'wr0ng-secret', wp_json_encode( $events ) );
	}

	public function test_a_failed_rest_login_is_sent_once(): void {
		$_SERVER['PHP_AUTH_USER'] = 'jane';
		$_SERVER['PHP_AUTH_PW']   = 'wrong';
		$GLOBALS['current_user']  = null;

		$this->assertSame( 0, get_current_user_id() );

		// The REST server determines the user again.
		$GLOBALS['current_user'] = null;
		$this->assertSame( 0, get_current_user_id() );

		$this->assertSame( [ 'auth.login_failed' ], array_column( $this->sent_events(), 'event' ) );
	}

	public function test_wrong_application_passwords_are_sent_once_for_two_factor_accounts(): void {
		add_filter( 'wp_is_application_passwords_available', '__return_true' );
		add_filter( 'application_password_is_api_request', '__return_true' );
		WP_Application_Passwords::create_new_application_password( $this->user_id, [ 'name' => 'Deploy' ] );
		$this->sent_events();

		// The account password is still valid here, so this is not a failure.
		$_SERVER['PHP_AUTH_USER'] = 'jane';
		$_SERVER['PHP_AUTH_PW']   = self::PASSWORD;
		$this->assertSame( $this->user_id, apply_filters( 'determine_current_user', false ) );
		$this->assertSame( [], $this->sent_events() );

		TwoFactorAuthentication::set_user_two_factor_enabled( true, $this->user_id );
		$this->sent_events();

		$this->assertEmpty( apply_filters( 'determine_current_user', false ) );
		$this->assertEmpty( apply_filters( 'determine_current_user', false ) );

		$events = $this->sent_events();
		$this->assertSame( [ 'auth.login_failed' ], array_column( $events, 'event' ) );
		$this->assertSame( 'jane', $events[0]['context']['target_user']['login'] );
	}

	public function test_an_application_password_is_sent_without_the_password(): void {
		[ $password, $item ] = WP_Application_Passwords::create_new_application_password( $this->user_id, [ 'name' => 'Deploy' ] );

		$events = $this->sent_events();

		$this->assertSame( [ 'auth.application_password_created' ], array_column( $events, 'event' ) );
		$this->assertSame( 'Deploy', $events[0]['context']['name'] );
		$this->assertStringNotContainsString( $password, wp_json_encode( $events ) );
		$this->assertStringNotContainsString( $item['password'], wp_json_encode( $events ) );
	}

	public function test_new_users_and_role_changes_are_sent(): void {
		wp_set_current_user( $this->user_id );

		$new_id = wp_insert_user( [ 'user_login' => 'eve', 'user_pass' => self::PASSWORD, 'role' => 'editor' ] );
		get_userdata( $new_id )->set_role( 'administrator' );

		$events = $this->sent_events();

		$this->assertSame( [ 'user.role_changed', 'user.created', 'user.role_changed' ], array_column( $events, 'event' ) );
		$this->assertSame( [ [], [ 'editor' ] ], [ $events[0]['context']['old'], $events[0]['context']['new'] ] );
		$this->assertSame( [ [ 'editor' ], [ 'administrator' ] ], [ $events[2]['context']['old'], $events[2]['context']['new'] ] );
		$this->assertSame( [ 'info', 'warning' ], [ $events[0]['level'], $events[2]['level'] ] );
		$this->assertSame( 'jane', $events[2]['user']['login'] );
	}

	public function test_only_real_password_changes_are_sent_and_never_the_password(): void {
		// Core re-hashes an unchanged password at login the same way.
		wp_set_password( self::PASSWORD, $this->user_id );
		$this->assertSame( [], $this->sent_events() );

		wp_set_password( 'n3w-secret-one', $this->user_id );
		wp_update_user( [ 'ID' => $this->user_id, 'user_pass' => 'n3w-secret-two' ] );

		$events = $this->sent_events();

		$this->assertSame( [ 'auth.password_changed', 'auth.password_changed' ], array_column( $events, 'event' ) );
		$this->assertStringNotContainsString( 'n3w-secret', wp_json_encode( $events ) );
	}

	public function test_account_changes_are_sent(): void {
		TwoFactorAuthentication::set_user_two_factor_enabled( true, $this->user_id );
		TwoFactorAuthentication::set_user_two_factor_enabled( true, $this->user_id );
		TwoFactorAuthentication::set_user_two_factor_enabled( false, $this->user_id );
		wp_update_user( [ 'ID' => $this->user_id, 'user_email' => 'new@example.org' ] );
		wp_update_user( [ 'ID' => $this->user_id, 'first_name' => 'Jane' ] );
		wp_delete_user( $this->user_id );

		$events = $this->sent_events();

		$this->assertSame( [ 'auth.two_factor_enabled', 'auth.two_factor_disabled', 'user.email_changed', 'user.deleted' ], array_values( array_diff( array_column( $events, 'event' ), [ 'user.removed_from_site' ] ) ) );
		$this->assertStringNotContainsString( 'new@example.org', wp_json_encode( $events ) );
	}

	public function test_changed_role_permissions_are_sent_as_one_net_change(): void {
		get_role( 'subscriber' )->add_cap( 'manage_options' );
		get_role( 'subscriber' )->add_cap( 'temporary' );
		get_role( 'subscriber' )->remove_cap( 'temporary' );
		get_role( 'editor' )->remove_cap( 'edit_posts' );

		$events = array_column( $this->sent_events(), null, 'message' );

		$this->assertCount( 2, $events );
		$subscriber = $events['Permissions of role subscriber changed'];
		$editor     = $events['Permissions of role editor changed'];
		$this->assertSame( [ [ 'manage_options' ], [], 'warning' ], [ $subscriber['context']['added'], $subscriber['context']['removed'], $subscriber['level'] ] );
		$this->assertSame( [ [], [ 'edit_posts' ], 'info' ], [ $editor['context']['added'], $editor['context']['removed'], $editor['level'] ] );
	}

	public function test_plugins_activated_without_the_hook_are_sent(): void {
		update_option( 'active_plugins', [ 'good/good.php' ] );
		do_action( 'activated_plugin', 'good/good.php', false );
		do_action( 'deactivated_plugin', 'evil/evil.php', false );
		update_option( 'active_plugins', [ 'good/good.php', 'evil/evil.php' ] );

		$events = $this->sent_events();

		$this->assertSame( [ 'plugin.activated', 'plugin.deactivated', 'plugin.activated' ], array_column( $events, 'event' ) );
		$this->assertSame( 'evil/evil.php', $events[2]['context']['plugin'] );
		$this->assertTrue( $events[2]['context']['direct'] );

		update_option( 'active_plugins', [] );
		$this->assertSame( [], $this->sent_events() );
	}

	public function test_only_successful_updates_are_sent(): void {
		apply_filters( 'upgrader_install_package_result', [ 'destination_name' => 'a' ], [ 'plugin' => 'a/a.php' ] );
		apply_filters( 'upgrader_install_package_result', new WP_Error( 'failed' ), [ 'theme' => 'b' ] );

		$this->assertSame( [ 'plugin.updated' ], array_column( $this->sent_events(), 'event' ) );
	}

	public function test_changed_files_are_sent(): void {
		do_action( 'bm_wpexp_files_changed', [ 'component' => 'plugin:shop', 'new' => false, 'count' => 2, 'files' => [ 'a.php', 'b.php' ] ] );
		do_action( 'bm_wpexp_files_checked', [ 'changed' => 2, 'components' => [] ] );

		$events = $this->sent_events();

		$this->assertSame( [ [ 'files.changed', 'warning' ], [ 'files.checked', 'info' ] ], array_map( static fn( $event ) => [ $event['event'], $event['level'] ], $events ) );
		$this->assertSame( '2 unexpected file changes in plugin:shop', $events[0]['message'] );
		$this->assertSame( [ 'a.php', 'b.php' ], $events[0]['context']['files'] );
	}

	public function test_a_failed_mail_is_sent_without_the_message_or_recipient(): void {
		do_action( 'wp_mail_failed', new WP_Error( 'wp_mail_failed', 'Rejected: <bob@example.org> unknown', [ 'message' => 'Private text' ] ) );

		$events = $this->sent_events();

		$this->assertSame( 'Rejected: [email] unknown', $events[0]['context']['reason'] );
		$this->assertStringNotContainsString( 'Private text', wp_json_encode( $events ) );
	}

	public function test_only_the_watched_settings_are_sent(): void {
		update_option( 'users_can_register', '1' );
		update_option( 'default_role', 'administrator' );
		update_option( 'admin_email', 'eve@example.org' );
		update_option( 'siteurl', 'https://evil.example.org' );
		update_option( 'home', 'https://evil.example.org' );
		update_option( 'blogname', 'Something else' );

		$changes = array_column( array_column( $this->sent_events(), 'context' ), 'new', 'setting' );

		$this->assertSame( [
			'users_can_register' => '1',
			'default_role'       => 'administrator',
			'admin_email'        => 'eve@example.org',
			'siteurl'            => 'https://evil.example.org',
			'home'               => 'https://evil.example.org',
		], $changes );
	}

	public function test_undelivered_events_are_sent_with_the_next_heartbeat(): void {
		// Delivery failures are written to the error log.
		ini_set( 'error_log', '/dev/null' );

		$this->status = 500;
		update_option( 'default_role', 'editor' );
		Telemetry::flush();

		Telemetry::send_heartbeat();

		// Better Stack is not contacted again by the next request.
		$this->requests = [];
		update_option( 'default_role', 'author' );
		Telemetry::flush();
		$this->assertSame( [], $this->urls() );

		$this->status = 202;
		Telemetry::send_heartbeat();
		$this->assertSame( [ 'https://logs.example.org' ], $this->urls() );

		$events = $this->sent_events();
		$this->assertSame( [ 'setting.changed', 'setting.changed', 'telemetry.heartbeat' ], array_column( $events, 'event' ) );
		$this->assertSame( [ 'editor', 'author' ], array_column( array_column( $events, 'context' ), 'new' ) );

		Telemetry::send_heartbeat();
		$this->assertSame( [ 'telemetry.heartbeat' ], array_column( $this->sent_events(), 'event' ) );
	}

	private function health_request( string $secret ): \WP_REST_Response {
		$request = new WP_REST_Request( 'GET', '/bm-wp-experience/v1/application-health' );
		$request->set_header( 'oh-dear-health-check-secret', $secret );

		return rest_get_server()->dispatch( $request );
	}

	/**
	 * Move the last heartbeat back in time.
	 */
	private function age_heartbeat( string $key, int $minutes ): void {
		$last = get_site_option( Telemetry::HEARTBEAT_OPTION );

		update_site_option( Telemetry::HEARTBEAT_OPTION, array_merge( $last, [ $key => time() - $minutes * MINUTE_IN_SECONDS ] ) );
	}

	public function test_oh_dear_is_told_when_events_stop_arriving(): void {
		$check = fn() => $this->health_request( 'oh-dear-secret' )->get_data()['checkResults'][0];

		$this->assertSame( 'failed', $check()['status'], 'No heartbeat yet.' );

		Telemetry::send_heartbeat();
		$this->assertSame( 'ok', $check()['status'] );
		$this->assertEqualsWithDelta( time(), $this->health_request( 'oh-dear-secret' )->get_data()['finishedAt'], 5 );

		// A short outage is not reported, a longer one is, with its reason.
		ini_set( 'error_log', '/dev/null' );
		$this->status = 401;
		$this->age_heartbeat( 'accepted_at', 14 );
		Telemetry::send_heartbeat();
		$this->assertSame( 'ok', $check()['status'] );

		$this->age_heartbeat( 'accepted_at', 16 );
		Telemetry::send_heartbeat();
		$this->assertSame( 'failed', $check()['status'] );
		$this->assertStringContainsString( 'HTTP 401', $check()['notificationMessage'] );

		$this->status = 202;
		Telemetry::send_heartbeat();
		$this->assertSame( 'ok', $check()['status'] );

		// Cron stopped.
		$this->age_heartbeat( 'ran_at', 16 );
		$this->assertSame( 'failed', $check()['status'] );
		$this->assertStringContainsString( 'cron', $check()['notificationMessage'] );
	}

	public function test_an_agent_in_the_tarpit_is_sent(): void {
		do_action( 'bm_wpexp_tarpit_caught', [ 'trap' => 'folders', 'ip' => '192.0.2.10', 'method' => 'GET', 'url' => '/backups/', 'user_agent' => 'Agent' ] );

		$events = $this->sent_events();

		$this->assertSame( [ 'tarpit.caught' ], array_column( $events, 'event' ) );
		$this->assertSame( '192.0.2.10', $events[0]['ip'] );
		$this->assertSame( 'folders', $events[0]['context']['trap'] );
	}

	public function test_the_health_endpoint_needs_the_secret(): void {
		wp_set_current_user( 0 );

		$this->assertSame( 401, $this->health_request( 'wrong' )->get_status() );
		$this->assertSame( 401, $this->health_request( '' )->get_status() );
		$this->assertSame( 200, $this->health_request( 'oh-dear-secret' )->get_status() );
	}

	public function test_only_the_health_endpoint_skips_the_rest_restriction(): void {
		wp_set_current_user( 0 );

		$GLOBALS['wp']->query_vars['rest_route'] = '/bm-wp-experience/v1/application-health';
		$this->assertNotWPError( rest_get_server()->check_authentication() );

		$GLOBALS['wp']->query_vars['rest_route'] = '/wp/v2/posts';
		$this->assertWPError( rest_get_server()->check_authentication() );
	}

	public function test_the_heartbeat_is_scheduled_every_five_minutes(): void {
		Telemetry::schedule_heartbeat();

		$this->assertSame( 300, wp_get_scheduled_event( Telemetry::HEARTBEAT_HOOK )->interval );
	}
}
