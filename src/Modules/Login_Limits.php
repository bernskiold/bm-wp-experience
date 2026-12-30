<?php
/**
 * Login Limits
 *
 * Pauses password sign-ins after repeated failures. Covers every sign-in that
 * goes through WordPress, such as the login form, shop forms and the REST API.
 *
 * An account is only paused for the IP address that failed. Otherwise anyone
 * could lock an administrator out by typing wrong passwords.
 */

namespace Bernskiold\WP\Experience\Modules;

use Bernskiold\WP\Experience\Modules\Security\TwoFactorAuthentication;
use WP_Error;
use WP_User;

class Login_Limits extends Module {

	protected const TRANSIENT_PREFIX = 'bm_wpexp_login_';

	/**
	 * Failures that this request has counted. A REST request signs in twice
	 * with the same details, which is one attempt.
	 */
	protected static array $counted = [];

	public static function hooks(): void {
		// Last, because WordPress checks the password even after an error.
		add_filter( 'authenticate', [ self::class, 'limit' ], PHP_INT_MAX, 3 );

		// Two-factor stops the request at priority 2.
		add_action( 'wp_login', [ self::class, 'clear' ], 1 );
		add_action( 'password_reset', static fn( WP_User $user ) => self::clear( $user->user_login ) );
	}

	/**
	 * Refuse the sign-in during a pause, even if the password is right, and
	 * count it if it failed.
	 *
	 * @param WP_User|WP_Error|null $user
	 * @param string                $username
	 * @param string                $password
	 *
	 * @return WP_User|WP_Error|null
	 */
	public static function limit( $user, $username, $password ) {
		$ip = self::get_ip();

		// WordPress also comes here to read the login cookie, without a password.
		if ( ! $ip || '' === (string) $username || '' === (string) $password ) {
			return $user;
		}

		$keys    = self::get_keys( (string) $username, $ip );
		$attempt = hash( 'sha256', $username . '|' . $password );

		foreach ( $keys as $scope => $key ) {
			$state = self::get_state( $key );

			if ( self::get_max_attempts( $scope ) > 0 && $state['count'] >= self::get_max_attempts( $scope ) ) {
				$minutes = (int) ceil( ( $state['until'] - time() ) / MINUTE_IN_SECONDS );

				return new WP_Error( 'bm_wpexp_login_paused', sprintf(
					/* translators: 1. Number of minutes */
					_n( 'Too many failed sign-in attempts. Please wait %d minute and try again.', 'Too many failed sign-in attempts. Please wait %d minutes and try again.', $minutes, 'bm-wp-experience' ),
					$minutes
				) );
			}
		}

		if ( ! $user instanceof WP_User && ! in_array( $attempt, self::$counted, true ) ) {
			self::$counted[] = $attempt;

			foreach ( $keys as $scope => $key ) {
				self::count_failure( $scope, $key );
			}
		}

		return $user;
	}

	/**
	 * Forget the failures of this account. Those of the IP address stay, so
	 * that an attacker cannot erase them by signing in to an account of their own.
	 */
	public static function clear( string $username ): void {
		$ip = self::get_ip();

		if ( $ip ) {
			delete_transient( self::get_keys( $username, $ip )['account'] );
		}
	}

	protected static function count_failure( string $scope, string $key ): void {
		$state = self::get_state( $key );
		++$state['count'];

		// The pause has its full length, no matter when the first failure was.
		if ( 1 === $state['count'] || $state['count'] === self::get_max_attempts( $scope ) ) {
			$state['until'] = time() + self::get_duration();
		}

		set_transient( $key, $state, max( 1, $state['until'] - time() ) );
	}

	/**
	 * @return array{count: int, until: int}
	 */
	protected static function get_state( string $key ): array {
		$state = get_transient( $key );

		return is_array( $state ) && $state['until'] > time() ? $state : [ 'count' => 0, 'until' => 0 ];
	}

	/**
	 * @return array{account: string, ip: string} Transient keys.
	 */
	protected static function get_keys( string $username, string $ip ): array {
		// The username and the e-mail address are the same account.
		$user    = get_user_by( 'login', $username ) ?: get_user_by( 'email', $username );
		$account = $user ? $user->ID : strtolower( $username );

		return [
			'account' => self::TRANSIENT_PREFIX . md5( "{$account}|{$ip}" ),
			'ip'      => self::TRANSIENT_PREFIX . md5( $ip ),
		];
	}

	/**
	 * The address to count failures for, or null if it is not the visitor's own.
	 *
	 * A private address belongs to a proxy in front of the site. All visitors
	 * share it, so a pause would shut out everyone.
	 */
	public static function get_ip(): ?string {
		$ip = preg_replace( '/^::ffff:(?=\d+\.)/i', '', TwoFactorAuthentication::get_client_ip() );

		if ( ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			return null;
		}

		// One IPv6 customer has at least a /64 network, and so countless addresses.
		return str_contains( $ip, ':' ) ? bin2hex( substr( (string) inet_pton( $ip ), 0, 8 ) ) : $ip;
	}

	protected static function get_max_attempts( string $scope ): int {
		return (int) apply_filters( 'bm_wpexp_login_max_attempts', 'ip' === $scope ? 20 : 5, $scope );
	}

	protected static function get_duration(): int {
		return (int) apply_filters( 'bm_wpexp_login_pause_duration', 15 * MINUTE_IN_SECONDS );
	}
}
