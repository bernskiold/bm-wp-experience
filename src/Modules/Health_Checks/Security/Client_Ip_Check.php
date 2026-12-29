<?php

namespace Bernskiold\WP\Experience\Modules\Health_Checks\Security;

use Bernskiold\WP\Experience\Modules\Login_Limits;
use Bernskiold\WP\Experience\Modules\Security\TwoFactorAuthentication;

/**
 * Behind a proxy, all visitors can seem to have the same IP address. The limits
 * for failed sign-ins then do not work, or shut out everyone.
 */
class Client_Ip_Check extends Security_Check {

	public static string $key = 'bm_client_ip';

	protected static function test(): array {
		if ( self::is_visitor_ip() ) {
			return [
				'label'       => __( 'The site knows the IP address of its visitors.', 'bm-wp-experience' ),
				'description' => sprintf( '<p>%s</p>', __( 'The site can pause sign-ins from an IP address after too many failures.', 'bm-wp-experience' ) ),
			];
		}

		return [
			'status'      => 'recommended',
			'label'       => __( 'The site sees the IP address of a proxy instead of its visitors.', 'bm-wp-experience' ),
			'description' => sprintf(
				'<p>%s</p><p>%s</p>',
				/* translators: 1. IP address */
				esc_html( sprintf( __( 'Your IP address seems to be %s. It belongs to a proxy or an internal network. The limits for failed sign-ins cannot tell visitors apart, so they do not work, or one attacker can pause sign-ins for everyone.', 'bm-wp-experience' ), TwoFactorAuthentication::get_client_ip() ) ),
				/* translators: 1. Filter name */
				esc_html( sprintf( __( 'To fix, set the visitor\'s IP address in the server configuration, or return it from the %s filter.', 'bm-wp-experience' ), 'bm_wpexp_two_factor_client_ip' ) )
			),
		];
	}

	protected static function is_visitor_ip(): bool {
		// WordPress also runs the tests in a scheduled event, which has no visitor.
		if ( wp_doing_cron() || 'production' !== wp_get_environment_type() ) {
			return true;
		}

		$forwarded = ( $_SERVER['HTTP_CF_CONNECTING_IP'] ?? '' ) . ( $_SERVER['HTTP_X_FORWARDED_FOR'] ?? '' );

		return Login_Limits::get_ip() && ( ! $forwarded || str_contains( $forwarded, TwoFactorAuthentication::get_client_ip() ) );
	}

	public static function get_label(): string {
		return __( 'IP Address of Visitors', 'bm-wp-experience' );
	}
}
