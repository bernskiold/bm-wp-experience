<?php

namespace Bernskiold\WP\Experience\Tests;

use Bernskiold\WP\Experience\Modules\Access_Review;
use DateTimeImmutable;
use DateTimeZone;
use WP_Application_Passwords;

class AccessReviewTest extends TestCase {

	private function enable( string $recipients = 'one@example.org, two@example.org' ): void {
		update_option( Access_Review::ENABLED_OPTION, true );
		update_option( Access_Review::RECIPIENTS_OPTION, $recipients );
	}

	/**
	 * Logins of the test users in each group, without the default admin.
	 */
	private function get_logins_by_role(): array {
		$logins = array_map( static fn( $users ) => array_values( array_diff( wp_list_pluck( $users, 'user_login' ), [ 'admin' ] ) ), Access_Review::get_users_by_role() );

		return array_filter( $logins );
	}

	/**
	 * @dataProvider quarter_starts
	 */
	public function test_review_is_due_on_the_first_day_of_the_next_quarter( string $now, string $expected ): void {
		$timezone = new DateTimeZone( 'Europe/Stockholm' );
		$next     = Access_Review::get_next_quarter_start( new DateTimeImmutable( $now, $timezone ) );

		$this->assertSame( $expected, $next->format( 'Y-m-d H:i T' ) );
	}

	public static function quarter_starts(): array {
		return [
			'the moment a review is sent' => [ '2027-01-01 08:00', '2027-04-01 08:00 CEST' ],
			'last day of a quarter'       => [ '2027-03-31 23:59', '2027-04-01 08:00 CEST' ],
			'31st before a shorter month' => [ '2027-08-31 12:00', '2027-10-01 08:00 CEST' ],
			'year rollover'               => [ '2026-12-29 12:00', '2027-01-01 08:00 CET' ],
		];
	}

	public function test_schedule_follows_the_settings(): void {
		Access_Review::sync_schedule();
		$this->assertFalse( wp_next_scheduled( Access_Review::CRON_HOOK ) );

		$this->enable( '' );
		Access_Review::sync_schedule();
		$this->assertFalse( wp_next_scheduled( Access_Review::CRON_HOOK ), 'Nobody to send to.' );

		$this->enable();
		Access_Review::sync_schedule();
		$this->assertGreaterThan( time(), wp_next_scheduled( Access_Review::CRON_HOOK ) );

		update_option( Access_Review::ENABLED_OPTION, false );
		Access_Review::sync_schedule();
		$this->assertFalse( wp_next_scheduled( Access_Review::CRON_HOOK ) );
	}

	public function test_users_with_access_are_grouped_by_role(): void {
		add_role( 'bm_customer', 'Customer', [ 'read' => true, 'edit_posts' => false ] );
		add_role( 'bm_shop', 'Shop Manager', [ 'read' => true, 'manage_shop' => true ] );

		self::factory()->user->create( [ 'user_login' => 'anna', 'role' => 'administrator' ] );
		self::factory()->user->create( [ 'user_login' => 'erik', 'role' => 'editor' ] )
			&& get_user_by( 'login', 'erik' )->add_role( 'bm_shop' );
		self::factory()->user->create( [ 'user_login' => 'sven', 'role' => 'subscriber' ] );
		self::factory()->user->create( [ 'user_login' => 'kund', 'role' => 'bm_customer' ] );
		self::factory()->user->create( [ 'user_login' => 'both', 'role' => 'subscriber' ] )
			&& get_user_by( 'login', 'both' )->add_role( 'bm_customer' );
		self::factory()->user->create( [ 'user_login' => 'none', 'role' => '' ] );
		self::factory()->user->create( [ 'user_login' => 'extra', 'role' => 'subscriber' ] )
			&& get_user_by( 'login', 'extra' )->add_cap( 'manage_options' );

		$groups = $this->get_logins_by_role();

		remove_role( 'bm_customer' );
		remove_role( 'bm_shop' );

		$this->assertSame( [
			'Administrator'                    => [ 'anna' ],
			'Editor'                           => [ 'erik' ],
			'Shop Manager'                     => [ 'erik' ],
			'Individually granted permissions' => [ 'extra' ],
		], $groups );
	}

	public function test_super_admins_are_listed_even_when_not_on_the_site(): void {
		$this->skipWithoutMultisite();

		$user_id = self::factory()->user->create( [ 'user_login' => 'super' ] );
		remove_user_from_blog( $user_id, get_current_blog_id() );
		grant_super_admin( $user_id );

		$this->assertSame( [ 'Super Admin' => [ 'super' ] ], $this->get_logins_by_role() );
	}

	public function test_review_is_sent_as_html_to_every_recipient(): void {
		$this->enable();
		self::factory()->user->create( [ 'role' => 'editor', 'display_name' => 'Anna & Co', 'user_email' => 'anna@example.org' ] );
		reset_phpmailer_instance();

		do_action( Access_Review::CRON_HOOK );

		$mailer = tests_retrieve_phpmailer_instance();
		$this->assertSame( [ 'one@example.org', 'two@example.org' ], array_column( $mailer->getToAddresses(), 0 ) );
		$this->assertSame( 'text/html', $mailer->ContentType );
		$this->assertStringContainsString( 'Editor (1)', $mailer->Body );
		$this->assertStringContainsString( 'Anna &amp; Co', $mailer->Body );
		$this->assertStringContainsString( 'anna@example.org', $mailer->Body );
		$this->assertSame( 'text/plain', apply_filters( 'wp_mail_content_type', 'text/plain' ), 'Other e-mails stay plain text.' );
	}

	public function test_review_shows_how_each_account_is_used(): void {
		update_option( 'date_format', 'Y-m-d' );
		update_option( Access_Review::RECORDING_SINCE_OPTION, strtotime( '2026-12-29 12:00 UTC' ) );

		$old = self::factory()->user->create_and_get( [ 'user_registered' => '2020-01-01 00:00:00' ] );
		$new = self::factory()->user->create_and_get( [ 'user_registered' => '2027-02-03 12:00:00' ] );
		$this->assertSame( 'none since 2026-12-29', Access_Review::describe_last_login( $old ) );
		$this->assertSame( 'none since 2027-02-03', Access_Review::describe_last_login( $new ) );

		do_action( 'wp_login', $old->user_login, $old );
		do_action( 'bm_wpexp_two_factor_login', $new->ID );
		$this->assertSame( wp_date( 'Y-m-d' ), Access_Review::describe_last_login( $old ) );
		$this->assertSame( wp_date( 'Y-m-d' ), Access_Review::describe_last_login( $new ) );

		$this->assertSame( [], Access_Review::describe_application_passwords( $old ) );
		WP_Application_Passwords::create_new_application_password( $old->ID, [ 'name' => 'Zapier' ] );
		$this->assertSame( [ 'Zapier, never used' ], Access_Review::describe_application_passwords( $old ) );

		$item = WP_Application_Passwords::get_user_application_passwords( $old->ID )[0];
		WP_Application_Passwords::record_application_password_usage( $old->ID, $item['uuid'] );
		$this->assertSame( [ 'Zapier, last used ' . wp_date( 'Y-m-d' ) ], Access_Review::describe_application_passwords( $old ) );
	}

	public function test_a_sign_in_that_waits_for_two_factor_is_not_recorded(): void {
		// Two-factor is required for editors in this suite.
		$user = self::factory()->user->create_and_get( [ 'role' => 'editor' ] );
		add_filter( 'send_auth_cookies', '__return_false' );
		add_action( 'bm_wpexp_before_two_factor_login_template', static function ( $template, $args ) {
			throw new Template_Exception( $template, $args );
		}, 10, 2 );

		try {
			do_action( 'wp_login', $user->user_login, $user );
			$this->fail( 'Two-factor did not stop the sign-in.' );
		} catch ( Template_Exception $e ) {
			$this->assertSame( '', get_user_meta( $user->ID, Access_Review::LAST_LOGIN_META_KEY, true ) );
		}
	}

	public function test_invalid_recipients_are_removed_with_an_error(): void {
		require_once ABSPATH . 'wp-admin/includes/template.php';

		$this->assertSame( 'one@example.org, two@example.org', Access_Review::sanitize_recipients( ' one@example.org,,nope, two@example.org,one@example.org ' ) );
		$this->assertStringContainsString( 'nope', get_settings_errors( Access_Review::RECIPIENTS_OPTION )[0]['message'] );
	}
}
