<?php

namespace Bernskiold\WP\Experience\Tests;

use Bernskiold\WP\Experience\Modules\Health_Checks\Security\Client_Ip_Check;
use WP_User;

class LoginLimitsTest extends TestCase {

	private const PASSWORD = 'c0rrect-h0rse-battery';

	private static int $guess = 0;

	public function set_up(): void {
		parent::set_up();

		$_SERVER['REMOTE_ADDR'] = '192.0.2.10';

		foreach ( [ 'anna', 'erik' ] as $login ) {
			self::factory()->user->create( [ 'user_login' => $login, 'user_email' => "{$login}@example.org", 'user_pass' => self::PASSWORD ] );
		}
	}

	public function tear_down(): void {
		$_SERVER['REMOTE_ADDR'] = '127.0.0.1';
		unset( $_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW'], $_SERVER['HTTP_X_FORWARDED_FOR'] );

		parent::tear_down();
	}

	private function fail_sign_in( string $username, int $times ): void {
		for ( $i = 0; $i < $times; $i++ ) {
			$this->assertNotSame( 'bm_wpexp_login_paused', wp_authenticate( $username, 'wrong-' . ++self::$guess )->get_error_code(), "Attempt {$i} for {$username}." );
		}
	}

	private function assertPaused( string $username ): void {
		$result = wp_authenticate( $username, self::PASSWORD );

		$this->assertWPError( $result );
		$this->assertSame( 'bm_wpexp_login_paused', $result->get_error_code() );
	}

	private function assertCanSignIn( string $username ): void {
		$this->assertInstanceOf( WP_User::class, wp_authenticate( $username, self::PASSWORD ) );
	}

	public function test_an_account_is_paused_after_five_failures_even_with_the_right_password(): void {
		$this->fail_sign_in( 'anna', 4 );
		$this->assertCanSignIn( 'anna' );

		// The e-mail address is the same account.
		$this->fail_sign_in( 'anna@example.org', 1 );
		$this->assertPaused( 'anna' );
		$this->assertPaused( 'anna@example.org' );
		$this->assertCanSignIn( 'erik' );
	}

	public function test_a_pause_does_not_lock_the_owner_out_from_another_address(): void {
		$this->fail_sign_in( 'anna', 5 );
		$this->assertPaused( 'anna' );

		$_SERVER['REMOTE_ADDR'] = '192.0.2.11';
		$this->assertCanSignIn( 'anna' );
	}

	public function test_an_address_is_paused_after_twenty_failures_for_any_username(): void {
		foreach ( [ 'a', 'b', 'c', 'd' ] as $username ) {
			$this->fail_sign_in( $username, 4 );
		}
		$this->fail_sign_in( 'e', 3 );
		$this->assertCanSignIn( 'anna' );

		$this->fail_sign_in( 'f', 1 );
		$this->assertPaused( 'anna' );
	}

	public function test_a_successful_login_clears_the_account_but_not_the_address(): void {
		$this->fail_sign_in( 'anna', 4 );
		do_action( 'wp_login', 'anna', get_user_by( 'login', 'erik' ) );
		$this->fail_sign_in( 'anna', 4 );

		foreach ( [ 'a', 'b', 'c' ] as $username ) {
			$this->fail_sign_in( $username, 4 );
		}

		$this->assertPaused( 'erik' );
	}

	public function test_a_new_password_ends_the_pause_of_the_account(): void {
		$this->fail_sign_in( 'anna', 5 );
		reset_password( get_user_by( 'login', 'anna' ), self::PASSWORD );

		$this->assertCanSignIn( 'anna' );
	}

	public function test_a_pause_ends_by_itself(): void {
		add_filter( 'bm_wpexp_login_pause_duration', static fn() => 1 );

		$this->fail_sign_in( 'anna', 5 );
		$this->assertPaused( 'anna' );

		sleep( 2 );
		$this->assertCanSignIn( 'anna' );
	}

	public function test_a_rest_request_counts_once(): void {
		$_SERVER['PHP_AUTH_USER'] = 'anna';

		for ( $i = 1; $i <= 4; $i++ ) {
			$_SERVER['PHP_AUTH_PW'] = "rest-wrong-{$i}";
			apply_filters( 'determine_current_user', false );
			apply_filters( 'determine_current_user', false );
		}

		$this->assertCanSignIn( 'anna' );
	}

	public function test_addresses_in_one_ipv6_network_count_together(): void {
		foreach ( range( 1, 5 ) as $i ) {
			$_SERVER['REMOTE_ADDR'] = "2a00:1450:4001:81b::{$i}";
			$this->fail_sign_in( 'anna', 1 );
		}
		$this->assertPaused( 'anna' );

		$_SERVER['REMOTE_ADDR'] = '2a00:1450:4001:81c::1';
		$this->assertCanSignIn( 'anna' );
	}

	public function test_nobody_is_paused_behind_an_internal_proxy(): void {
		$_SERVER['REMOTE_ADDR'] = '10.0.0.5';
		$this->fail_sign_in( 'anna', 25 );

		$this->assertCanSignIn( 'anna' );
		$this->assertSame( 'recommended', Client_Ip_Check::make()['status'] );
	}

	public function test_site_health_notices_a_public_proxy(): void {
		$this->assertSame( 'good', Client_Ip_Check::make()['status'] );

		$_SERVER['HTTP_X_FORWARDED_FOR'] = '198.51.100.7, 203.0.113.9';
		$this->assertSame( 'recommended', Client_Ip_Check::make()['status'] );

		add_filter( 'bm_wpexp_two_factor_client_ip', static fn() => '198.51.100.7' );
		$this->assertSame( 'good', Client_Ip_Check::make()['status'] );
	}

	public function test_the_limits_can_be_turned_off(): void {
		add_filter( 'bm_wpexp_login_max_attempts', '__return_zero' );
		$this->fail_sign_in( 'anna', 25 );

		$this->assertCanSignIn( 'anna' );
	}
}
