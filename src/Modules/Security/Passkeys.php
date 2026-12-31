<?php

namespace Bernskiold\WP\Experience\Modules\Security;

use Bernskiold\WP\Experience\Core\Hookable;
use Bernskiold\WP\Experience\Modules\Login_Limits;
use Bernskiold\WP\Experience\Plugin;
use lbuchs\WebAuthn\WebAuthn;
use Throwable;
use WP_Error;
use WP_User;

/**
 * Passkeys
 *
 * Lets users sign in with a passkey instead of a password. The device checks
 * a fingerprint, face or PIN before it answers, so a passkey is two factors
 * on its own and the two-factor code is skipped. The password of a user with
 * a passkey is not enough anymore: it needs the passkey, a two-factor code or
 * a backup code as a second step.
 *
 * The sign-in goes through the normal login form and the authenticate filter,
 * so other plugins see it like any other sign-in.
 */
class Passkeys implements Hookable {

	public const ASSET_HANDLE = 'bm-wp-experience-passkeys';

	/**
	 * Login form field with the answer from the browser.
	 */
	public const FIELD = 'bmwp_passkey';

	/**
	 * Each passkey is a user meta row of its own. The key ends with a hash of
	 * the credential ID, so that the owner can be found through the index.
	 */
	private const META_PREFIX          = 'bmwp_passkey_';
	private const USER_HANDLE_META_KEY = 'bmwp_passkeys_user_handle';

	private const CHALLENGE_PREFIX   = 'bmwp_passkey_challenge_';
	private const CHALLENGE_LIFETIME = 5 * MINUTE_IN_SECONDS;

	/**
	 * The user who signed in with a passkey during this request.
	 */
	protected static int $signed_in_user = 0;

	public static function hooks(): void {
		// User profile section.
		add_action( 'admin_enqueue_scripts', [ self::class, 'enqueue_profile_assets' ] );
		add_action( 'show_user_profile', [ self::class, 'user_profile_section_content' ], 11 );
		add_action( 'edit_user_profile', [ self::class, 'user_profile_section_content' ], 11 );

		// AJAX actions.
		add_action( 'wp_ajax_bmwp_passkey_register_options', [ self::class, '_ajax_register_options' ] );
		add_action( 'wp_ajax_nopriv_bmwp_passkey_register_options', [ self::class, '_ajax_register_options' ] );
		add_action( 'wp_ajax_bmwp_passkey_register', [ self::class, '_ajax_register' ] );
		add_action( 'wp_ajax_nopriv_bmwp_passkey_register', [ self::class, '_ajax_register' ] );
		add_action( 'wp_ajax_bmwp_passkey_delete', [ self::class, '_ajax_delete' ] );
		add_action( 'wp_ajax_bmwp_passkey_login_options', [ self::class, '_ajax_login_options' ] );
		add_action( 'wp_ajax_nopriv_bmwp_passkey_login_options', [ self::class, '_ajax_login_options' ] );

		// Tell the user, who can then act if it was someone else.
		add_action( 'bm_wpexp_passkey_added', static fn( int $user_id, string $name ) => self::send_mail( $user_id, $name, true ), 10, 2 );
		add_action( 'bm_wpexp_passkey_removed', static fn( int $user_id, string $name ) => self::send_mail( $user_id, $name, false ), 10, 2 );

		// Login form.
		add_action( 'login_enqueue_scripts', [ self::class, 'enqueue_login_assets' ] );
		add_action( 'login_form', [ self::class, 'login_button' ] );

		// After WordPress has handled the empty password (20) and an existing
		// login cookie (30), and before the check for spam accounts (99).
		add_filter( 'authenticate', [ self::class, 'authenticate' ], 40, 3 );
	}

	// ---------------------------------------------------------------------
	// Relying party: the site, as the browser and the device know it.
	// ---------------------------------------------------------------------

	/**
	 * The domain that passkeys belong to. They only work on this domain and
	 * its subdomains.
	 */
	public static function get_rp_id(): string {
		$host = strtolower( (string) wp_parse_url( site_url(), PHP_URL_HOST ) );

		return (string) apply_filters( 'bm_wpexp_passkey_domain', $host );
	}

	/**
	 * The origin of the login page and the admin panel, as browsers write it.
	 */
	protected static function get_origin(): string {
		$url    = wp_parse_url( site_url( '', 'login' ) );
		$origin = strtolower( ( $url['scheme'] ?? '' ) . '://' . ( $url['host'] ?? '' ) . ':' . ( $url['port'] ?? '' ) );

		// Browsers leave the default port out.
		return (string) preg_replace( '/^(http:.*):80$|^(https:.*):443$|:$/', '$1$2', $origin );
	}

	/**
	 * Browsers only allow passkeys over HTTPS, and on localhost.
	 */
	public static function is_available(): bool {
		return extension_loaded( 'openssl' )
			&& extension_loaded( 'mbstring' )
			&& ( str_starts_with( self::get_origin(), 'https://' ) || 'localhost' === self::get_rp_id() );
	}

	protected static function get_webauthn(): WebAuthn {
		$name = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );

		return new WebAuthn( $name ?: self::get_rp_id(), self::get_rp_id(), null, true );
	}

	// ---------------------------------------------------------------------
	// Storage.
	// ---------------------------------------------------------------------

	/**
	 * @return array<string, array{id: string, public_key: string, sign_count: int, domain: string, name: string, created: int, last_used: int}> Keyed by meta key, oldest first.
	 */
	public static function get_passkeys( int $user_id ): array {
		$passkeys = [];

		foreach ( (array) get_user_meta( $user_id ) as $key => $values ) {
			if ( str_starts_with( (string) $key, self::META_PREFIX ) ) {
				$passkeys[ $key ] = maybe_unserialize( $values[0] );
			}
		}

		uasort( $passkeys, static fn( $a, $b ) => $a['created'] <=> $b['created'] );

		return $passkeys;
	}

	/**
	 * Whether the user has a passkey for this site, or for another site in the
	 * network. The login is shared, so that one also protects the password.
	 *
	 * Does not look at HTTPS, or a request over HTTP would skip the second
	 * step. Passkeys from an old domain do not count, so that a move or a
	 * staging copy does not lock anyone out.
	 */
	public static function has_passkey( int $user_id ): bool {
		$domains = array_unique( array_column( self::get_passkeys( $user_id ), 'domain' ) );

		if ( in_array( self::get_rp_id(), $domains, true ) ) {
			return true;
		}

		return $domains && is_multisite() && get_sites( [ 'domain__in' => $domains, 'count' => true ] ) > 0;
	}

	/**
	 * Whether the user has a passkey that works on this site.
	 */
	public static function has_usable_passkey( int $user_id ): bool {
		return self::is_available() && in_array( self::get_rp_id(), array_column( self::get_passkeys( $user_id ), 'domain' ), true );
	}

	protected static function meta_key( string $credential_id ): string {
		return self::META_PREFIX . hash( 'sha256', $credential_id );
	}

	protected static function find_owner( string $meta_key ): ?WP_User {
		$users = get_users( [
			'meta_key'     => $meta_key,
			'meta_compare' => 'EXISTS',
			'number'       => 1,
			'blog_id'      => 0,
		] );

		return $users[0] ?? null;
	}

	/**
	 * A random ID that the device stores with the passkey. A device keeps one
	 * passkey for each of these, so a new one replaces the old.
	 */
	protected static function get_user_handle( int $user_id ): string {
		$handle = get_user_meta( $user_id, self::USER_HANDLE_META_KEY, true );

		if ( ! is_string( $handle ) || '' === $handle ) {
			$handle = bin2hex( random_bytes( 32 ) );
			update_user_meta( $user_id, self::USER_HANDLE_META_KEY, $handle );
		}

		return $handle;
	}

	// ---------------------------------------------------------------------
	// Challenges: random values that make each answer valid only once.
	// ---------------------------------------------------------------------

	protected static function challenge_key( string $challenge ): string {
		return self::CHALLENGE_PREFIX . hash( 'sha256', $challenge );
	}

	/**
	 * @param int $user_id The user who adds a passkey, or 0 for a sign-in.
	 */
	protected static function save_challenge( string $challenge, int $user_id ): void {
		set_transient( self::challenge_key( $challenge ), [ 'user_id' => $user_id ], self::CHALLENGE_LIFETIME );
	}

	/**
	 * Read what the browser signed, and use up its challenge.
	 *
	 * @return string|null The challenge, or null if we did not ask for this answer.
	 */
	protected static function use_challenge( string $client_data_json, int $user_id ): ?string {
		$client_data = json_decode( $client_data_json, true );

		// The library only compares the end of the domain, so the origin is
		// checked in full here.
		if ( ! is_array( $client_data ) || self::get_origin() !== ( $client_data['origin'] ?? null ) || ! empty( $client_data['crossOrigin'] ) ) {
			return null;
		}

		$challenge = self::base64url_decode( $client_data['challenge'] ?? null );
		$key       = self::challenge_key( $challenge );
		$saved     = get_transient( $key );

		// Of two requests at the same time, only one manages to delete it.
		if ( ! is_array( $saved ) || $user_id !== $saved['user_id'] || ! delete_transient( $key ) ) {
			return null;
		}

		return $challenge;
	}

	/**
	 * @param mixed $value
	 */
	protected static function base64url_decode( $value ): string {
		return is_string( $value ) ? (string) base64_decode( strtr( $value, '-_', '+/' ), true ) : '';
	}

	/**
	 * Decode the fields of an answer from the browser. Missing or malformed
	 * ones become empty strings, which never pass the verification.
	 *
	 * @param mixed    $json
	 * @param string[] $fields
	 *
	 * @return array<string, string>
	 */
	protected static function decode_answer( $json, array $fields ): array {
		$answer = is_string( $json ) ? json_decode( wp_unslash( $json ), true ) : null;
		$answer = is_array( $answer ) ? $answer : [];
		$result = [];

		foreach ( $fields as $field ) {
			$result[ $field ] = self::base64url_decode( $answer[ $field ] ?? null );
		}

		return $result;
	}

	// ---------------------------------------------------------------------
	// Profile screen.
	// ---------------------------------------------------------------------

	protected static function register_assets(): void {
		$asset_file = Plugin::get_path( 'assets/scripts/dist/passkeys.asset.php' );
		$asset      = file_exists( $asset_file ) ? require $asset_file : [];

		wp_register_script(
			self::ASSET_HANDLE,
			Plugin::get_assets_url( 'scripts/dist/passkeys.js' ),
			$asset['dependencies'] ?? [],
			$asset['version'] ?? Plugin::get_version(),
			[
				'in_footer' => true,
				'strategy'  => 'defer',
			]
		);
	}

	public static function enqueue_profile_assets( string $hook_suffix ): void {
		if ( ! in_array( $hook_suffix, [ 'profile.php', 'user-edit.php' ], true ) ) {
			return;
		}

		self::register_assets();
		wp_enqueue_script( self::ASSET_HANDLE );
	}

	public static function user_profile_section_content( WP_User $user ): void {
		$user_id  = $user->ID;
		$passkeys = self::get_passkeys( $user_id );

		// Only the owner can add one, because it ends up on the device in use.
		$can_add = self::is_available() && get_current_user_id() === $user_id;

		if ( $can_add || $passkeys ) {
			include Plugin::get_view_path( 'admin/passkeys' );
		}
	}

	/**
	 * Get the user who adds a passkey, on the profile or in the forced setup
	 * at login. Stops the request if it is not allowed.
	 *
	 * @return array{0: WP_User, 1: ?string} User and session token.
	 */
	protected static function check_register_request(): array {
		[ $user_id, $token ] = TwoFactorAuthentication::resolve_setup_request( 'passkey' ) ?? [ 0, null ];

		$user = get_userdata( $user_id );

		if ( ! $user || ( is_user_logged_in() && get_current_user_id() !== $user_id ) ) {
			wp_send_json_error();
		}

		return [ $user, $token ];
	}

	/**
	 * Check the password of the user who adds a passkey. Wrong ones count as
	 * failed sign-ins, so that nobody can guess without a limit.
	 *
	 * @return WP_User|WP_Error
	 */
	protected static function check_password( WP_User $user ) {
		// Not unslashed: WordPress hashes passwords with the slashes it adds.
		$password = is_string( $_POST['password'] ?? null ) ? trim( $_POST['password'] ) : '';
		$error    = new WP_Error( 'bm_wpexp_wrong_password', __( 'The password is not correct.', 'bm-wp-experience' ) );

		if ( '' === $password ) {
			return $error;
		}

		$is_correct = wp_check_password( $password, $user->user_pass, $user->ID );

		return Login_Limits::limit( $is_correct ? $user : $error, $user->user_login, $password );
	}

	/**
	 * The challenge from here is also the proof that the password was right:
	 * without one, _ajax_register() refuses the passkey.
	 */
	public static function _ajax_register_options(): void {
		[ $user, $token ] = self::check_register_request();

		if ( ! self::is_available() ) {
			wp_send_json_error();
		}

		// An open session is not enough, because a passkey outlives it. The
		// forced setup at login comes right after the password.
		if ( null === $token ) {
			$result = self::check_password( $user );

			if ( is_wp_error( $result ) ) {
				wp_send_json_error( [ 'password_error' => $result->get_error_message() ] );
			}
		}

		// The device refuses to make a second passkey for the same account.
		$existing = array_filter( self::get_passkeys( $user->ID ), static fn( $passkey ) => self::get_rp_id() === $passkey['domain'] );

		$webauthn = self::get_webauthn();
		$options  = $webauthn->getCreateArgs(
			(string) hex2bin( self::get_user_handle( $user->ID ) ),
			$user->user_login,
			$user->display_name,
			self::CHALLENGE_LIFETIME,
			'required',
			'required',
			null,
			array_map( static fn( $passkey ) => self::base64url_decode( $passkey['id'] ), array_values( $existing ) )
		)->publicKey;

		// We have no use for the make and model of the device.
		$options->attestation = 'none';
		unset( $options->extensions );

		self::save_challenge( $webauthn->getChallenge()->getBinaryString(), $user->ID );

		wp_send_json_success( $options );
	}

	public static function _ajax_register(): void {
		[ $user, $token ] = self::check_register_request();

		$answer    = self::decode_answer( $_POST['credential'] ?? null, [ 'clientDataJSON', 'attestationObject' ] );
		$challenge = self::use_challenge( $answer['clientDataJSON'], $user->ID );

		if ( null === $challenge ) {
			wp_send_json_error();
		}

		try {
			$result = self::get_webauthn()->processCreate( $answer['clientDataJSON'], $answer['attestationObject'], $challenge, true );
		} catch ( Throwable $e ) {
			wp_send_json_error();
		}

		$meta_key = self::meta_key( $result->credentialId );
		$name     = mb_substr( sanitize_text_field( wp_unslash( (string) ( $_POST['name'] ?? '' ) ) ), 0, 100 );

		if ( self::find_owner( $meta_key ) ) {
			wp_send_json_error();
		}

		$passkey = [
			'id'         => rtrim( strtr( base64_encode( $result->credentialId ), '+/', '-_' ), '=' ),
			'public_key' => $result->credentialPublicKey,
			'sign_count' => (int) $result->signatureCounter,
			'domain'     => self::get_rp_id(),
			'name'       => '' === $name ? __( 'Passkey', 'bm-wp-experience' ) : $name,
			'created'    => time(),
			'last_used'  => 0,
		];

		$had_second_step = TwoFactorAuthentication::has_second_step( $user->ID );

		if ( ! add_user_meta( $user->ID, $meta_key, wp_slash( $passkey ), true ) ) {
			wp_send_json_error();
		}

		if ( null !== $token ) {
			TwoFactorAuthentication::end_session( $token );
		}

		// Codes from a setup that nobody finished are replaced. Anyone with the
		// password could have seen them.
		$recovery_codes = ! $had_second_step || ! TwoFactorAuthentication::get_recovery_codes( $user->ID )
			? TwoFactorAuthentication::generate_and_save_recovery_codes( $user->ID )
			: [];

		/**
		 * Fires when a user has added a passkey.
		 *
		 * @param int    $user_id User ID.
		 * @param string $name    Name of the passkey.
		 */
		do_action( 'bm_wpexp_passkey_added', $user->ID, $passkey['name'] );

		wp_send_json_success( [ 'recovery_codes' => $recovery_codes ] );
	}

	public static function _ajax_delete(): void {
		[ $user_id ] = TwoFactorAuthentication::resolve_setup_request( 'passkey' ) ?? [ 0 ];

		$meta_key = sanitize_key( (string) ( $_POST['passkey'] ?? '' ) );
		$passkey  = $user_id ? self::get_passkeys( $user_id )[ $meta_key ] ?? null : null;

		if ( ! $passkey || ! delete_user_meta( $user_id, $meta_key ) ) {
			wp_send_json_error();
		}

		TwoFactorAuthentication::delete_unused_recovery_codes( $user_id );

		/**
		 * Fires when a passkey has been removed from a user.
		 *
		 * @param int    $user_id User ID.
		 * @param string $name    Name of the passkey.
		 */
		do_action( 'bm_wpexp_passkey_removed', $user_id, $passkey['name'] );

		wp_send_json_success();
	}

	// ---------------------------------------------------------------------
	// E-mails to the user.
	// ---------------------------------------------------------------------

	/**
	 * @param bool $added Whether the passkey was added or removed.
	 */
	protected static function send_mail( int $user_id, string $name, bool $added ): void {
		$user = get_userdata( $user_id );

		if ( ! $user || ! $user->user_email ) {
			return;
		}

		$switched = switch_to_user_locale( $user_id );

		if ( $added ) {
			/* translators: 1. Site Name */
			$subject = __( '[%s] A passkey was added to your account', 'bm-wp-experience' );
			$message = [
				/* translators: 1. Name of the passkey */
				sprintf( __( 'The passkey "%s" can now be used to log in to your account.', 'bm-wp-experience' ), $name ),
				__( 'If you did not add it, remove it on your profile and change your password. A new password alone does not remove the passkey.', 'bm-wp-experience' ),
			];
		} else {
			/* translators: 1. Site Name */
			$subject = __( '[%s] A passkey was removed from your account', 'bm-wp-experience' );
			$message = [
				/* translators: 1. Name of the passkey */
				sprintf( __( 'The passkey "%s" can no longer be used to log in to your account.', 'bm-wp-experience' ), $name ),
				__( 'If neither you nor an administrator removed it, change your password.', 'bm-wp-experience' ),
			];
		}

		array_push(
			$message,
			'',
			/* translators: 1. URL of the profile */
			sprintf( __( 'Your profile: %s', 'bm-wp-experience' ), get_edit_profile_url( $user_id ) ),
			/* translators: 1. Username */
			sprintf( __( 'Username: %s', 'bm-wp-experience' ), $user->user_login ),
			/* translators: 1. Date and time */
			sprintf( __( 'Time: %s', 'bm-wp-experience' ), wp_date( 'Y-m-d H:i:s T' ) )
		);

		// Only the user can add one. An administrator who removes it has an
		// address that the user has no need for.
		if ( $added ) {
			/* translators: 1. IP address */
			$message[] = sprintf( __( 'IP address: %s', 'bm-wp-experience' ), TwoFactorAuthentication::get_client_ip() );
		}

		wp_mail( $user->user_email, sprintf( $subject, wp_specialchars_decode( get_option( 'blogname' ), ENT_QUOTES ) ), implode( "\n", $message ) );

		if ( $switched ) {
			restore_previous_locale();
		}
	}

	// ---------------------------------------------------------------------
	// Sign-in.
	// ---------------------------------------------------------------------

	public static function enqueue_login_assets(): void {
		if ( ! self::is_available() ) {
			return;
		}

		self::register_assets();
		wp_enqueue_script( self::ASSET_HANDLE );

		TwoFactorAuthentication::register_assets();
		wp_enqueue_style( TwoFactorAuthentication::ASSET_HANDLE );
	}

	/**
	 * The button, inside a login form.
	 *
	 * @param string $login_url Where to send the passkey, if the form itself posts somewhere else.
	 * @param bool   $primary   Whether this is the main button of the form.
	 */
	public static function login_button( string $login_url = '', bool $primary = false ): void {
		if ( self::is_available() ) {
			include Plugin::get_view_path( 'public/passkey-login' );
		}
	}

	/**
	 * Nobody is signed in yet, so this does not say who has passkeys. The
	 * browser lists the ones that it has for this site.
	 */
	public static function _ajax_login_options(): void {
		if ( ! self::is_available() ) {
			wp_send_json_error();
		}

		$webauthn = self::get_webauthn();
		$options  = $webauthn->getGetArgs( [], self::CHALLENGE_LIFETIME, true, true, true, true, true, 'required' )->publicKey;

		self::save_challenge( $webauthn->getChallenge()->getBinaryString(), 0 );

		wp_send_json_success( $options );
	}

	/**
	 * Sign in with the passkey, if the login form has one.
	 *
	 * @param WP_User|WP_Error|null $user
	 * @param string                $username
	 * @param string                $password
	 *
	 * @return WP_User|WP_Error|null
	 */
	public static function authenticate( $user, $username, $password ) {
		if ( empty( $_POST[ self::FIELD ] ) || '' !== (string) $password || ! self::is_available() ) {
			return $user;
		}

		// Another plugin has refused the sign-in for a reason of its own.
		if ( is_wp_error( $user ) && array_diff( $user->get_error_codes(), [ 'empty_username', 'empty_password', 'expired_session' ] ) ) {
			return $user;
		}

		$owner = self::verify_sign_in( $_POST[ self::FIELD ] );

		if ( ! $owner ) {
			return new WP_Error( 'bm_wpexp_passkey_failed', __( '<strong>Error:</strong> The passkey could not be verified. Please try again, or log in with your password.', 'bm-wp-experience' ) );
		}

		/** This filter is documented in wp-includes/user.php. Plugins use it to block accounts. */
		$owner = apply_filters( 'wp_authenticate_user', $owner, '' );

		if ( $owner instanceof WP_User ) {
			self::$signed_in_user = $owner->ID;
		}

		return $owner;
	}

	/**
	 * @param mixed $json
	 *
	 * @return WP_User|null The owner of the passkey, or null if it is not valid.
	 */
	protected static function verify_sign_in( $json ): ?WP_User {
		$answer    = self::decode_answer( $json, [ 'id', 'clientDataJSON', 'authenticatorData', 'signature', 'userHandle' ] );
		$challenge = self::use_challenge( $answer['clientDataJSON'], 0 );

		if ( null === $challenge ) {
			return null;
		}

		$meta_key = self::meta_key( $answer['id'] );
		$user     = self::find_owner( $meta_key );

		if ( ! $user || ! hash_equals( self::get_user_handle( $user->ID ), bin2hex( $answer['userHandle'] ) ) ) {
			return null;
		}

		$passkey  = get_user_meta( $user->ID, $meta_key, true );
		$webauthn = self::get_webauthn();

		try {
			// Also refuses a counter that did not go up, a sign of a copied key.
			$webauthn->processGet(
				$answer['clientDataJSON'],
				$answer['authenticatorData'],
				$answer['signature'],
				$passkey['public_key'],
				$challenge,
				$passkey['sign_count'],
				true
			);
		} catch ( Throwable $e ) {
			return null;
		}

		$passkey['sign_count'] = (int) $webauthn->getSignatureCounter();
		$passkey['last_used']  = time();
		update_user_meta( $user->ID, $meta_key, wp_slash( $passkey ) );

		return $user;
	}

	/**
	 * Whether this request signed the user in with a passkey.
	 */
	public static function has_signed_in( int $user_id ): bool {
		return $user_id > 0 && self::$signed_in_user === $user_id;
	}
}
