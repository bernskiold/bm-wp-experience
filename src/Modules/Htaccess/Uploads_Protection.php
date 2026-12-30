<?php

namespace Bernskiold\WP\Experience\Modules\Htaccess;

use Bernskiold\WP\Experience\Modules\Upload_Lock;
use Bernskiold\WP\Experience\Plugin;

/**
 * Goes in the uploads folder and not in the main file, so that it also works
 * when the uploads folder has been moved.
 */
class Uploads_Protection extends HtaccessRuleset {

	protected array $rules = [
		'enabled'  => '/\#\s+BM Block PHP in Uploads/si',
		'disabled' => '/\#\s+BM\s+Block\s+PHP\s+in\s+Uploads(.+?)\#\s+BM\s+Block\s+PHP\s+in\s+Uploads\s+END(\n)?/ims',
	];

	protected string $template = 'uploads.tpl';

	/**
	 * Replaces a rule that someone has changed.
	 */
	public function enable(): bool {
		$rule = trim( (string) file_get_contents( Plugin::get_path( 'stubs/htaccess/' . $this->template ) ) );

		if ( is_file( $this->get_path() ) && ! str_contains( (string) file_get_contents( $this->get_path() ), $rule ) ) {
			$this->disable();
		}

		return parent::enable();
	}

	public function get_path(): string {
		return Upload_Lock::get_uploads()['basedir'] . '/.htaccess';
	}
}
