<?php

namespace Bernskiold\WP\Experience\Modules\Tarpit;

use Bernskiold\WP\Experience\Enums\TarpitTrap;
use Bernskiold\WP\Experience\Modules\Tarpit;

/**
 * The token that the API trap leaks. It gives no access to anything.
 *
 * The signature uses a weak key on purpose, so that an agent can guess the key
 * and sign a changed token. The ID in the token identifies it after a change.
 */
class Fake_Token {

	public static function issue(): string {
		$random = Tarpit::random( 'token-dates' );

		$claims = [
			'sub'                              => Disguise::text( 'token_subject' ),
			'role'                             => Disguise::text( 'token_role' ),
			'scope'                            => 'read',
			// A date in 2025, and a date from 2033 to 2037.
			'iat'                              => $random->getInt( 1735689600, 1767225599 ),
			'exp'                              => $random->getInt( 1988150400, 2145916799 ),
			Disguise::text( 'token_id_claim' ) => self::id(),
		];

		$content = self::encode( (string) wp_json_encode( [ 'alg' => 'HS256', 'typ' => 'JWT' ] ) )
			. '.' . self::encode( (string) wp_json_encode( $claims ) );

		return $content . '.' . self::encode( hash_hmac( 'sha256', $content, Disguise::text( 'token_key' ), true ) );
	}

	/**
	 * Null for a token that did not come from the trap. A scanner sends such
	 * tokens too, so they do not identify an agent.
	 */
	public static function identify( string $token ): ?TarpitTrap {
		if ( hash_equals( self::issue(), $token ) ) {
			return TarpitTrap::LeakedToken;
		}

		$claims = json_decode( (string) base64_decode( strtr( explode( '.', $token )[1] ?? '', '-_', '+/' ) ), true );

		return is_array( $claims ) && in_array( self::id(), $claims, true ) ? TarpitTrap::ForgedToken : null;
	}

	protected static function id(): string {
		return substr( bin2hex( Tarpit::secret( 'token' ) ), 0, Tarpit::random( 'token-length' )->getInt( 16, 40 ) );
	}

	protected static function encode( string $value ): string {
		return rtrim( strtr( base64_encode( $value ), '+/', '-_' ), '=' );
	}
}
