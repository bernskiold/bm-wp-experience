<?php
/**
 * Upload Lock
 *
 * Stops the web server from running PHP files in the uploads folder. Many
 * attacks use a flaw in a plugin to upload a PHP file there, and then open it.
 *
 * A daily event adds the rule. Sites that already have this plugin then get it
 * without a new activation, and it comes back if someone removes it.
 */

namespace Bernskiold\WP\Experience\Modules;

use Bernskiold\WP\Experience\Modules\Htaccess\Uploads_Protection;

class Upload_Lock extends Module {

	public const CRON_HOOK = 'bm_wpexp_lock_uploads';

	public static function hooks(): void {
		add_action( 'init', [ self::class, 'schedule' ] );
		add_action( self::CRON_HOOK, [ self::class, 'sync' ] );
		register_deactivation_hook( BM_WP_EXPERIENCE_FILE_PATH, [ self::class, 'unschedule' ] );
	}

	/**
	 * A network has one uploads folder, so only its main site needs the event.
	 */
	public static function schedule(): void {
		if ( is_main_site() && ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_event( time(), 'daily', self::CRON_HOOK );
		}
	}

	public static function unschedule(): void {
		wp_clear_scheduled_hook( self::CRON_HOOK );
	}

	/**
	 * Add or remove the rule, in line with the setting.
	 */
	public static function sync(): void {
		$uploads = self::get_uploads();

		// Some sites keep their uploads in cloud storage, which runs no PHP.
		if ( ! apply_filters( 'bm_wpexp_modify_htaccess_on_install', true ) || wp_is_stream( $uploads['basedir'] ) || ! is_dir( $uploads['basedir'] ) ) {
			return;
		}

		if ( apply_filters( 'bm_wpexp_block_php_in_uploads', true ) ) {
			Uploads_Protection::activate();
		} elseif ( is_file( $uploads['basedir'] . '/.htaccess' ) ) {
			Uploads_Protection::deactivate();
		}
	}

	/**
	 * The uploads folder of the main site, which holds those of the other sites
	 * in a network.
	 *
	 * @return array{basedir: string, baseurl: string}
	 */
	public static function get_uploads(): array {
		if ( is_main_site() ) {
			return wp_get_upload_dir();
		}

		switch_to_blog( get_main_site_id() );
		$uploads = wp_get_upload_dir();
		restore_current_blog();

		return $uploads;
	}
}
