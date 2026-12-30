<?php

namespace Bernskiold\WP\Experience\Modules\Htaccess;

use Bernskiold\WP\Experience\Plugin;

/**
 * @phpstan-consistent-constructor
 */
abstract class HtaccessRuleset {

	protected string $template;
	protected array  $rules = [
		'enabled'  => '',
		'disabled' => '',
	];

	public static function activate(): bool {
		return ( new static() )->enable();
	}

	public static function deactivate(): bool {
		return ( new static() )->disable();
	}

	public function enable(): bool {
		if ( ! $this->ensure_exists_and_writeable() ) {
			return false;
		}

		if ( $this->is_enabled() ) {
			return true;
		}

		$existing_contents = preg_replace( $this->rules['disabled'], '', (string) file_get_contents( $this->get_path() ) );
		$new_contents      = file_get_contents( Plugin::get_path( 'stubs/htaccess/' . $this->template ) );

		$contents = $new_contents . PHP_EOL . $existing_contents;

		return $this->write( $contents );
	}

	public function disable(): bool {
		if ( ! $this->ensure_exists_and_writeable() ) {
			return false;
		}

		if ( ! $this->is_enabled() ) {
			return true;
		}

		$contents    = (string) file_get_contents( $this->get_path() );
		$new_content = preg_replace( $this->rules['disabled'], '', $contents );

		return $this->write( $new_content );
	}

	protected function write( string $content ): bool {
		$fp = fopen( $this->get_path(), 'wb+' );

		if ( ! $fp ) {
			return false;
		}

		if ( flock( $fp, LOCK_EX ) ) {
			fwrite( $fp, $content );
			flock( $fp, LOCK_UN );
			fclose( $fp );

			return true;
		}

		fclose( $fp );

		return false;
	}

	protected function ensure_exists_and_writeable(): bool {
		$path = $this->get_path();
		if ( ! is_file( $path ) ) {
			touch( $path );
		}

		if ( ! is_writeable( $this->get_path() ) ) {
			return false;
		}

		return true;
	}

	public function get_path(): string {
		return ABSPATH . '.htaccess';
	}

	protected function is_enabled(): bool {
		$contents = (string) file_get_contents( $this->get_path() );

		return (bool) preg_match( $this->rules['enabled'], $contents );
	}
}
