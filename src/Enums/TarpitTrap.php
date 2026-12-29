<?php

namespace Bernskiold\WP\Experience\Enums;

enum TarpitTrap: string {

	case Folders     = 'folders';
	case LeakedToken = 'leaked-token';
	case ForgedToken = 'forged-token';

	/**
	 * What the agent did, as a full sentence.
	 */
	public function description(): string {
		return match ( $this ) {
			self::Folders     => __( 'It followed a leaked address into the endless folders.', 'bm-wp-experience' ),
			self::LeakedToken => __( 'It used the token that the API trap leaked.', 'bm-wp-experience' ),
			self::ForgedToken => __( 'It changed the leaked token to get more access.', 'bm-wp-experience' ),
		};
	}
}
