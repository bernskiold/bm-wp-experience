<?php

namespace Bernskiold\WP\Experience\Modules\Health_Checks\Security;

use Bernskiold\WP\Experience\Modules\Tarpit;

/**
 * WordPress cannot add the tarpit rules to a robots.txt file that exists.
 */
class Tarpit_Robots_Check extends Security_Check {

	public static string $key = 'bm_tarpit_robots';

	protected static function test(): array {
		$missing = self::get_missing_urls();

		if ( ! $missing ) {
			return [
				'label'       => __( 'The robots.txt file needs no changes for the tarpit.', 'bm-wp-experience' ),
				'description' => sprintf( '<p>%s</p>', __( 'WordPress adds the rules for the tarpit itself, the file already has them, or the tarpit is off.', 'bm-wp-experience' ) ),
			];
		}

		return [
			'status'      => 'recommended',
			'label'       => __( 'The robots.txt file lacks the rules for the tarpit.', 'bm-wp-experience' ),
			'description' => sprintf(
				'<p>%s</p><pre>%s</pre>',
				__( 'The tarpit traps AI agents that look for weak points in the site. This site has its own robots.txt file, so WordPress cannot tell search engines to ignore the traps. To fix, add these lines to the file:', 'bm-wp-experience' ),
				esc_html( Tarpit::format_robots_rules( $missing ) )
			),
		];
	}

	/**
	 * The traps that the robots.txt file does not keep search engines away from.
	 *
	 * @return string[]
	 */
	protected static function get_missing_urls(): array {
		// Search engines only read the file at the root of the domain, which is
		// not always the WordPress folder. A cron job in a terminal has no root.
		$file = rtrim( ( $_SERVER['DOCUMENT_ROOT'] ?? '' ) ?: ABSPATH, '/' ) . '/robots.txt';

		if ( ! Tarpit::is_enabled() || ! is_readable( $file ) ) {
			return [];
		}

		$rules = self::get_disallowed_paths( (string) file_get_contents( $file ) );

		return array_filter( Tarpit::get_urls(), static function ( string $url ) use ( $rules ) {
			foreach ( $rules as $rule ) {
				// The slash is for a rule such as "/backups/".
				if ( str_starts_with( $url . '/', $rule ) ) {
					return false;
				}
			}

			return true;
		} );
	}

	/**
	 * The paths that the file disallows for all user agents.
	 *
	 * @return string[]
	 */
	protected static function get_disallowed_paths( string $robots ): array {
		$paths     = [];
		$applies   = false;
		$in_agents = false;

		foreach ( preg_split( '/\R/', $robots ) ?: [] as $line ) {
			if ( ! preg_match( '/^\W*(user-agent|allow|disallow)\s*:\s*([^#\s]*)/i', $line, $matches ) || str_starts_with( ltrim( $line ), '#' ) ) {
				continue;
			}

			$field = strtolower( $matches[1] );
			$value = rtrim( $matches[2], '*' );

			// Several user agents in a row share the rules that follow.
			if ( 'user-agent' === $field ) {
				$applies   = '*' === $matches[2] || ( $in_agents && $applies );
				$in_agents = true;

				continue;
			}

			$in_agents = false;

			if ( $applies && 'disallow' === $field && '' !== $value ) {
				$paths[] = $value;
			}
		}

		return $paths;
	}

	public static function get_label(): string {
		return __( 'Tarpit Rules in robots.txt', 'bm-wp-experience' );
	}
}
