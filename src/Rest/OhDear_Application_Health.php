<?php
/**
 * Oh Dear Application Health
 *
 * An endpoint that Oh Dear reads to see whether telemetry still reaches Better
 * Stack. It leaves out the Site Health tests on purpose: advice such as
 * "remove inactive themes" would turn into alerts.
 */

namespace Bernskiold\WP\Experience\Rest;

use Bernskiold\WP\Experience\Core\Hookable;
use Bernskiold\WP\Experience\Modules\Telemetry;
use WP_Error;
use WP_REST_Request;
use WP_REST_Response;

class OhDear_Application_Health implements Hookable {

	protected const REST_NAMESPACE = 'bm-wp-experience/v1';
	protected const REST_ROUTE     = '/application-health';

	public static function hooks(): void {
		if ( ! self::get_secret() ) {
			return;
		}

		add_action( 'rest_api_init', [ self::class, 'register_route' ] );

		// Before Rest_Api::restrict(), which rejects visitors at priority 99.
		add_filter( 'rest_authentication_errors', [ self::class, 'allow_request' ], 98 );
	}

	public static function register_route(): void {
		register_rest_route( self::REST_NAMESPACE, self::REST_ROUTE, [
			'methods'             => 'GET',
			'callback'            => [ self::class, 'callback' ],
			'permission_callback' => [ self::class, 'is_secret_valid' ],
		] );
	}

	/**
	 * Oh Dear has no WordPress account. The route checks its secret instead.
	 *
	 * @param WP_Error|bool|null $result
	 *
	 * @return WP_Error|bool|null
	 */
	public static function allow_request( $result ) {
		$route = untrailingslashit( (string) ( $GLOBALS['wp']->query_vars['rest_route'] ?? '' ) );

		return null === $result && '/' . self::REST_NAMESPACE . self::REST_ROUTE === $route ? true : $result;
	}

	public static function is_secret_valid( WP_REST_Request $request ): bool {
		return hash_equals( (string) self::get_secret(), (string) $request->get_header( 'oh-dear-health-check-secret' ) );
	}

	public static function callback(): WP_REST_Response {
		// Oh Dear rejects results that are more than 10 minutes old.
		return new WP_REST_Response( [
			'finishedAt'   => time(),
			'checkResults' => [ Telemetry::get_health() ],
		], 200, [ 'Cache-Control' => 'no-store' ] );
	}

	protected static function get_secret(): ?string {
		return defined( 'BM_WP_OH_DEAR_SECRET' ) ? BM_WP_OH_DEAR_SECRET : null;
	}
}
