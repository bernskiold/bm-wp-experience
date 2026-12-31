<?php

namespace Bernskiold\WP\Experience\Tests;

use Bernskiold\WP\Experience\Modules\Security\Passkeys;
use Bernskiold\WP\Experience\Modules\Security\TwoFactorAuthentication;
use PragmaRX\Google2FA\Google2FA;
use WP_Ajax_UnitTestCase;
use WP_Error;
use WP_User;
use WPAjaxDieContinueException;
use WPAjaxDieStopException;

/**
 * Passkeys: adding, removing and signing in, with a device that is simulated
 * in PHP. The suite runs with two-factor required, so a completed sign-in also
 * shows that a passkey skips the two-factor step.
 */
class PasskeysTest extends WP_Ajax_UnitTestCase {

	private const USER_PRESENT  = 0x01;
	private const USER_VERIFIED = 0x04;
	private const HAS_KEY       = 0x40;

	private const PASSWORD = 'Anna\'s "right" password';

	private int $editor_id;
	private int $other_editor_id;
	private int $admin_id;

	/** @var array{key: \OpenSSLAsymmetricKey, id: string, user_handle: string, count: int} */
	private array $device;

	public function set_up(): void {
		parent::set_up();

		// The same as an HTTPS address in the settings, which is read at startup.
		force_ssl_admin( true );

		add_filter( 'send_auth_cookies', '__return_false' );
		add_action( 'bm_wpexp_before_two_factor_login_template', static function ( $template, $args ) {
			throw new Template_Exception( $template, $args );
		}, 10, 2 );

		$this->editor_id       = self::factory()->user->create( [ 'role' => 'editor', 'user_pass' => wp_slash( self::PASSWORD ) ] );
		$this->other_editor_id = self::factory()->user->create( [ 'role' => 'editor', 'user_pass' => wp_slash( self::PASSWORD ) ] );
		$this->admin_id        = self::factory()->user->create( [ 'role' => 'administrator', 'user_pass' => wp_slash( self::PASSWORD ) ] );

		$this->device = [
			'key'         => openssl_pkey_new( [ 'curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC ] ),
			'id'          => random_bytes( 32 ),
			'user_handle' => '',
			'count'       => 0,
		];
	}

	public function tear_down(): void {
		$_POST    = [];
		$_REQUEST = [];
		$_SERVER['REMOTE_ADDR'] = '127.0.0.1';
		force_ssl_admin( false );

		parent::tear_down();
	}

	// ---------------------------------------------------------------------
	// Helpers.
	// ---------------------------------------------------------------------

	private static function encode( string $data ): string {
		return rtrim( strtr( base64_encode( $data ), '+/', '-_' ), '=' );
	}

	private static function decode( string $data ): string {
		return (string) base64_decode( strtr( $data, '-_', '+/' ) );
	}

	private function ajax( string $action, array $fields = [] ): array {
		$_POST    = wp_slash( $fields );
		$_REQUEST = $_POST;

		try {
			$this->_handleAjax( 'bmwp_passkey_' . $action );
		} catch ( WPAjaxDieContinueException | WPAjaxDieStopException $e ) {
			// Expected: wp_send_json_* ends the request.
		}

		$response             = json_decode( $this->_last_response, true );
		$this->_last_response = '';
		$_POST                = [];
		$_REQUEST             = [];

		return $response;
	}

	private function profile_request( string $action, int $acting_user, int $target_user, array $fields = [] ): array {
		wp_set_current_user( $acting_user );

		return $this->ajax( $action, $fields + [
			'user_id' => $target_user,
			'nonce'   => wp_create_nonce( TwoFactorAuthentication::nonce_action( 'passkey', $target_user ) ),
		] );
	}

	private function client_data( string $type, string $challenge, string $origin ): string {
		return (string) wp_json_encode( [ 'type' => $type, 'challenge' => $challenge, 'origin' => $origin, 'crossOrigin' => false ] );
	}

	/**
	 * What the browser sends after navigator.credentials.create().
	 */
	private function create_credential( array $options, array $overrides = [] ): string {
		$this->device['user_handle'] = self::decode( $options['user']['id'] );

		$point = openssl_pkey_get_details( $this->device['key'] )['ec'];
		$key   = "\xa5\x01\x02\x03\x26\x20\x01"
			. "\x21\x58\x20" . str_pad( $point['x'], 32, "\0", STR_PAD_LEFT )
			. "\x22\x58\x20" . str_pad( $point['y'], 32, "\0", STR_PAD_LEFT );

		$data = hash( 'sha256', 'example.org', true )
			. chr( $overrides['flags'] ?? self::USER_PRESENT | self::USER_VERIFIED | self::HAS_KEY )
			. pack( 'N', 0 )
			. str_repeat( "\0", 16 )
			. pack( 'n', strlen( $this->device['id'] ) ) . $this->device['id']
			. $key;

		return (string) wp_json_encode( [
			'clientDataJSON'    => self::encode( $this->client_data( 'webauthn.create', $options['challenge'], $overrides['origin'] ?? 'https://example.org' ) ),
			'attestationObject' => self::encode( "\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58" . chr( strlen( $data ) ) . $data ),
		] );
	}

	private function get_register_options( int $user_id ): array {
		return $this->profile_request( 'register_options', $user_id, $user_id, [ 'password' => self::PASSWORD ] )['data'];
	}

	/**
	 * @return string[] The new backup codes.
	 */
	private function register( int $user_id, string $name = 'Laptop' ): array {
		$options  = $this->get_register_options( $user_id );
		$response = $this->profile_request( 'register', $user_id, $user_id, [
			'name'       => $name,
			'credential' => $this->create_credential( $options ),
		] );

		$this->assertTrue( $response['success'] );
		wp_set_current_user( 0 );

		return $response['data']['recovery_codes'];
	}

	/**
	 * Sign in with the right password.
	 *
	 * @return Template_Exception|WP_User The screen for the second step, or the user.
	 */
	private function sign_in_with_password( int $user_id ) {
		wp_set_password( wp_slash( self::PASSWORD ), $user_id );
		$_POST = [];

		try {
			return wp_signon( [ 'user_login' => get_userdata( $user_id )->user_login, 'user_password' => wp_slash( self::PASSWORD ), 'remember' => false ] );
		} catch ( Template_Exception $template ) {
			return $template;
		}
	}

	/**
	 * What the login form sends after navigator.credentials.get().
	 */
	private function get_credential( array $overrides = [] ): string {
		$options     = $this->ajax( 'login_options' )['data'];
		$count       = $overrides['count'] ?? ++$this->device['count'];
		$client_data = $this->client_data( $overrides['type'] ?? 'webauthn.get', $overrides['challenge'] ?? $options['challenge'], $overrides['origin'] ?? 'https://example.org' );
		$data        = hash( 'sha256', $overrides['domain'] ?? 'example.org', true )
			. chr( $overrides['flags'] ?? self::USER_PRESENT | self::USER_VERIFIED )
			. pack( 'N', $count );

		openssl_sign( $data . hash( 'sha256', $client_data, true ), $signature, $overrides['key'] ?? $this->device['key'], OPENSSL_ALGO_SHA256 );

		return (string) wp_json_encode( [
			'id'                => self::encode( $this->device['id'] ),
			'clientDataJSON'    => self::encode( $client_data ),
			'authenticatorData' => self::encode( $data ),
			'signature'         => self::encode( $signature ),
			'userHandle'        => self::encode( $overrides['user_handle'] ?? $this->device['user_handle'] ),
		] );
	}

	/**
	 * Submit the login form.
	 *
	 * @return WP_User|WP_Error
	 */
	private function sign_in( string $credential, string $username = '', string $password = '' ) {
		$_POST = wp_slash( [ Passkeys::FIELD => $credential ] );

		return wp_signon( [ 'user_login' => $username, 'user_password' => $password, 'remember' => false ] );
	}

	// ---------------------------------------------------------------------
	// Adding and removing.
	// ---------------------------------------------------------------------

	public function test_a_user_can_add_a_passkey_and_sign_in_without_a_code(): void {
		$this->register( $this->editor_id, 'Anna\'s laptop' );

		$passkeys = array_values( Passkeys::get_passkeys( $this->editor_id ) );
		$this->assertSame( [ 'Anna\'s laptop' ], array_column( $passkeys, 'name' ) );

		$user = $this->sign_in( $this->get_credential() );

		$this->assertInstanceOf( WP_User::class, $user );
		$this->assertSame( $this->editor_id, $user->ID );
		$this->assertGreaterThan( 0, array_values( Passkeys::get_passkeys( $this->editor_id ) )[0]['last_used'] );
	}

	public function test_nobody_can_add_a_passkey_for_someone_else(): void {
		$response = $this->profile_request( 'register_options', $this->admin_id, $this->editor_id, [ 'password' => self::PASSWORD ] );

		$this->assertFalse( $response['success'] );
	}

	public function test_adding_a_passkey_needs_the_password(): void {
		foreach ( [ [], [ 'password' => '' ], [ 'password' => 'wrong' ], [ 'password' => [ self::PASSWORD ] ] ] as $fields ) {
			$response = $this->profile_request( 'register_options', $this->editor_id, $this->editor_id, $fields );

			$this->assertFalse( $response['success'] );
			$this->assertSame( [ 'password_error' ], array_keys( $response['data'] ), 'There is no challenge to continue with.' );
		}
	}

	public function test_guessing_the_password_on_the_profile_is_limited(): void {
		$_SERVER['REMOTE_ADDR'] = '192.0.2.10';

		for ( $i = 0; $i < 5; $i++ ) {
			$this->profile_request( 'register_options', $this->editor_id, $this->editor_id, [ 'password' => "guess {$i}" ] );
		}

		$response = $this->profile_request( 'register_options', $this->editor_id, $this->editor_id, [ 'password' => self::PASSWORD ] );
		$this->assertFalse( $response['success'] );
		$this->assertStringContainsString( 'Too many failed', $response['data']['password_error'] );
	}

	public function test_the_user_gets_an_email_about_each_change(): void {
		$email = get_userdata( $this->editor_id )->user_email;

		reset_phpmailer_instance();
		$this->register( $this->editor_id, 'Work laptop' );
		$mailer = tests_retrieve_phpmailer_instance();
		$this->assertCount( 1, $mailer->mock_sent );
		$this->assertSame( $email, $mailer->get_recipient( 'to' )->address );
		$this->assertStringContainsString( 'was added', $mailer->get_sent()->subject );
		$this->assertStringContainsString( 'Work laptop', $mailer->get_sent()->body );

		// Someone else removes it, and the owner is the one to tell.
		reset_phpmailer_instance();
		$remover = is_multisite() ? $this->editor_id : $this->admin_id;
		$this->profile_request( 'delete', $remover, $this->editor_id, [ 'passkey' => array_key_first( Passkeys::get_passkeys( $this->editor_id ) ) ] );
		$mailer = tests_retrieve_phpmailer_instance();
		$this->assertCount( 1, $mailer->mock_sent );
		$this->assertSame( $email, $mailer->get_recipient( 'to' )->address );
		$this->assertStringContainsString( 'was removed', $mailer->get_sent()->subject );
	}

	public function test_a_challenge_only_works_for_the_user_who_asked(): void {
		$options  = $this->get_register_options( $this->editor_id );
		$response = $this->profile_request( 'register', $this->other_editor_id, $this->other_editor_id, [
			'credential' => $this->create_credential( $options ),
		] );

		$this->assertFalse( $response['success'] );
		$this->assertSame( [], Passkeys::get_passkeys( $this->other_editor_id ) );
	}

	/**
	 * @dataProvider invalid_registrations
	 */
	public function test_invalid_registrations_are_refused( array $overrides ): void {
		$options  = $this->get_register_options( $this->editor_id );
		$response = $this->profile_request( 'register', $this->editor_id, $this->editor_id, [
			'credential' => $this->create_credential( $options, $overrides ),
		] );

		$this->assertFalse( $response['success'] );
		$this->assertSame( [], Passkeys::get_passkeys( $this->editor_id ) );
	}

	public static function invalid_registrations(): array {
		return [
			'other site'        => [ [ 'origin' => 'https://evilexample.org' ] ],
			'user not verified' => [ [ 'flags' => self::USER_PRESENT | self::HAS_KEY ] ],
		];
	}

	public function test_removing_needs_permission_to_edit_the_user(): void {
		$this->register( $this->editor_id );
		$passkey = [ 'passkey' => array_key_first( Passkeys::get_passkeys( $this->editor_id ) ) ];

		$this->assertFalse( $this->profile_request( 'delete', $this->other_editor_id, $this->editor_id, $passkey )['success'] );
		$this->assertCount( 1, Passkeys::get_passkeys( $this->editor_id ) );

		$this->assertTrue( $this->profile_request( 'delete', is_multisite() ? $this->editor_id : $this->admin_id, $this->editor_id, $passkey )['success'] );
		$this->assertSame( [], Passkeys::get_passkeys( $this->editor_id ) );
		$this->assertWPError( $this->sign_in( $this->get_credential() ) );
	}

	public function test_removing_only_accepts_passkeys(): void {
		$response = $this->profile_request( 'delete', $this->editor_id, $this->editor_id, [ 'passkey' => 'nickname' ] );

		$this->assertFalse( $response['success'] );
		$this->assertTrue( metadata_exists( 'user', $this->editor_id, 'nickname' ) );
	}

	// ---------------------------------------------------------------------
	// Signing in.
	// ---------------------------------------------------------------------

	/**
	 * @dataProvider invalid_sign_ins
	 */
	public function test_invalid_sign_ins_are_refused( array $overrides ): void {
		$this->register( $this->editor_id );

		$result = $this->sign_in( $this->get_credential( $overrides ) );

		$this->assertWPError( $result );
		$this->assertSame( 'bm_wpexp_passkey_failed', $result->get_error_code() );
	}

	public static function invalid_sign_ins(): array {
		return [
			'other site with the same ending' => [ [ 'origin' => 'https://evilexample.org' ] ],
			'subdomain'                       => [ [ 'origin' => 'https://shop.example.org' ] ],
			'no HTTPS'                        => [ [ 'origin' => 'http://example.org' ] ],
			'signed for another domain'       => [ [ 'domain' => 'example.com' ] ],
			'user not verified'               => [ [ 'flags' => self::USER_PRESENT ] ],
			'unknown challenge'               => [ [ 'challenge' => 'dW5rbm93bg' ] ],
			'registration answer'             => [ [ 'type' => 'webauthn.create' ] ],
			'another account'                 => [ [ 'user_handle' => 'someone else' ] ],
			'another key'                     => [ [ 'key' => openssl_pkey_new( [ 'curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC ] ) ] ],
		];
	}

	public function test_an_answer_works_only_once(): void {
		$this->register( $this->editor_id );

		// Synced passkeys do not count, so only the challenge stops a repeat.
		$credential = $this->get_credential( [ 'count' => 0 ] );

		$this->assertInstanceOf( WP_User::class, $this->sign_in( $credential ) );
		$this->assertWPError( $this->sign_in( $credential ) );
		$this->assertInstanceOf( WP_User::class, $this->sign_in( $this->get_credential( [ 'count' => 0 ] ) ) );
	}

	public function test_a_counter_that_does_not_go_up_is_refused(): void {
		$this->register( $this->editor_id );

		$this->assertInstanceOf( WP_User::class, $this->sign_in( $this->get_credential( [ 'count' => 5 ] ) ) );
		$this->assertWPError( $this->sign_in( $this->get_credential( [ 'count' => 5 ] ) ) );
		$this->assertInstanceOf( WP_User::class, $this->sign_in( $this->get_credential( [ 'count' => 6 ] ) ) );
	}

	public function test_a_password_is_never_replaced_by_a_passkey(): void {
		$this->register( $this->editor_id );

		$result = $this->sign_in( $this->get_credential(), get_userdata( $this->editor_id )->user_login, 'wrong password' );

		$this->assertWPError( $result );
		$this->assertSame( 'incorrect_password', $result->get_error_code() );
	}

	public function test_accounts_that_another_plugin_blocks_stay_blocked(): void {
		$this->register( $this->editor_id );
		add_filter( 'wp_authenticate_user', static fn() => new WP_Error( 'blocked', 'Blocked.' ) );

		$result = $this->sign_in( $this->get_credential() );

		$this->assertWPError( $result );
		$this->assertSame( 'blocked', $result->get_error_code() );
	}

	// ---------------------------------------------------------------------
	// The second step after the password.
	// ---------------------------------------------------------------------

	public function test_a_password_needs_the_passkey_as_second_step(): void {
		add_filter( 'bm_wpexp_roles_requiring_two_factor', '__return_empty_array' );
		$this->assertInstanceOf( WP_User::class, $this->sign_in_with_password( $this->editor_id ) );

		$this->register( $this->editor_id );

		$this->assertSame( '2fa-login', $this->sign_in_with_password( $this->editor_id )->template );
		$this->assertTrue( TwoFactorAuthentication::needs_second_step( $this->editor_id ), 'The REST API refuses the password too.' );
	}

	public function test_the_second_step_does_not_depend_on_https(): void {
		$this->register( $this->editor_id );
		force_ssl_admin( false );

		$this->assertSame( '2fa-login', $this->sign_in_with_password( $this->editor_id )->template );
	}

	public function test_passkeys_from_an_old_domain_lock_nobody_out(): void {
		add_filter( 'bm_wpexp_roles_requiring_two_factor', '__return_empty_array' );
		$this->register( $this->editor_id );
		add_filter( 'bm_wpexp_passkey_domain', static fn() => 'new.example.com' );
		add_filter( 'sites_pre_query', static fn( $sites, $query ) => $query->query_vars['domain__in'] ? 0 : $sites, 10, 2 );

		$this->assertInstanceOf( WP_User::class, $this->sign_in_with_password( $this->editor_id ) );
	}

	public function test_a_passkey_protects_the_password_on_all_sites_in_the_network(): void {
		if ( ! is_multisite() ) {
			$this->markTestSkipped( 'Needs a network.' );
		}

		$this->register( $this->editor_id );
		add_filter( 'bm_wpexp_passkey_domain', static fn() => 'other.example.org' );

		$this->assertSame( '2fa-login', $this->sign_in_with_password( $this->editor_id )->template );
	}

	public function test_a_secret_that_was_never_activated_is_no_second_step(): void {
		$secret = TwoFactorAuthentication::get_or_generate_secret_for_user( $this->editor_id );
		$this->register( $this->editor_id );

		$_SERVER['REQUEST_METHOD'] = 'POST';
		$_POST                     = [
			TwoFactorAuthentication::SESSION_FIELD => $this->sign_in_with_password( $this->editor_id )->args['session'],
			'_wpnonce'                             => wp_create_nonce( TwoFactorAuthentication::LOGIN_NONCE_ACTION ),
			'two_factor_token'                     => ( new Google2FA() )->getCurrentOtp( $secret ),
		];
		$_REQUEST                  = $_POST;

		try {
			TwoFactorAuthentication::validate_login();
			$this->fail( 'Expected the second step again.' );
		} catch ( Template_Exception $template ) {
			$this->assertNotEmpty( $template->args['error'] );
		} finally {
			unset( $_SERVER['REQUEST_METHOD'] );
		}
	}

	public function test_the_first_passkey_replaces_codes_from_an_unfinished_setup(): void {
		$seen_by_someone = TwoFactorAuthentication::generate_and_save_recovery_codes( $this->editor_id );

		$codes = $this->register( $this->editor_id );

		$this->assertCount( 8, $codes );
		$this->assertSame( $codes, TwoFactorAuthentication::get_recovery_codes( $this->editor_id ) );
		$this->assertSame( [], array_intersect( $codes, $seen_by_someone ) );
	}

	public function test_backup_codes_stay_as_long_as_something_needs_them(): void {
		$codes = TwoFactorAuthentication::generate_and_save_recovery_codes( $this->editor_id );
		TwoFactorAuthentication::set_user_two_factor_enabled( true, $this->editor_id );

		$this->assertSame( [], $this->register( $this->editor_id ), 'The user has codes already.' );

		wp_set_current_user( $this->editor_id );
		$_POST = $_REQUEST = [
			'user_id' => $this->editor_id,
			'nonce'   => wp_create_nonce( TwoFactorAuthentication::nonce_action( 'deactivate', $this->editor_id ) ),
		];
		try {
			$this->_handleAjax( 'bmwp_deactivate_two_factor' );
		} catch ( WPAjaxDieContinueException $e ) {
			$this->_last_response = '';
		}
		$this->assertSame( $codes, TwoFactorAuthentication::get_recovery_codes( $this->editor_id ) );

		$this->profile_request( 'delete', $this->editor_id, $this->editor_id, [ 'passkey' => array_key_first( Passkeys::get_passkeys( $this->editor_id ) ) ] );
		$this->assertSame( [], TwoFactorAuthentication::get_recovery_codes( $this->editor_id ) );
	}

	// ---------------------------------------------------------------------
	// Forced setup at login (logged out).
	// ---------------------------------------------------------------------

	public function test_a_passkey_completes_the_forced_setup(): void {
		$screen = $this->sign_in_with_password( $this->editor_id );
		$this->assertSame( '2fa-activation', $screen->template );

		wp_set_current_user( 0 );
		$fields = [
			TwoFactorAuthentication::SESSION_FIELD => $screen->args['session'],
			'nonce'                                => wp_create_nonce( TwoFactorAuthentication::nonce_action( 'passkey' ) ),
			'user_id'                              => $this->other_editor_id,
		];

		$options  = $this->ajax( 'register_options', $fields )['data'];
		$response = $this->ajax( 'register', $fields + [ 'credential' => $this->create_credential( $options ) ] );

		$this->assertCount( 8, $response['data']['recovery_codes'] );
		$this->assertCount( 1, Passkeys::get_passkeys( $this->editor_id ) );
		$this->assertSame( [], Passkeys::get_passkeys( $this->other_editor_id ), 'The user comes from the session only.' );
		$this->assertFalse( $this->ajax( 'register_options', $fields )['success'], 'The session is over.' );
		$this->assertSame( '2fa-login', $this->sign_in_with_password( $this->editor_id )->template );
	}

	public function test_the_forced_setup_cannot_add_a_passkey_to_a_protected_account(): void {
		$this->register( $this->editor_id );

		foreach ( [ TwoFactorAuthentication::SESSION_PURPOSE_SETUP, TwoFactorAuthentication::SESSION_PURPOSE_LOGIN ] as $purpose ) {
			$response = $this->ajax( 'register_options', [
				TwoFactorAuthentication::SESSION_FIELD => TwoFactorAuthentication::create_session( $this->editor_id, $purpose ),
				'nonce'                                => wp_create_nonce( TwoFactorAuthentication::nonce_action( 'passkey' ) ),
			] );

			$this->assertFalse( $response['success'], $purpose );
		}
	}

	public function test_sites_without_https_have_no_passkeys(): void {
		force_ssl_admin( false );

		$this->assertFalse( Passkeys::is_available() );
		$this->assertFalse( $this->ajax( 'login_options' )['success'] );
	}
}
