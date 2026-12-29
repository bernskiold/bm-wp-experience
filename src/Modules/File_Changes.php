<?php
/**
 * File Changes
 *
 * Looks once a day for code that changed outside of an update, such as a back
 * door. WordPress and plugins from wordpress.org are compared with the
 * checksums that wordpress.org publishes. Everything else has no public
 * checksums, and is compared with the previous check.
 *
 * Malware can also change what this site remembers. The result of each check
 * therefore goes to Better Stack, where the site cannot change it.
 */

namespace Bernskiold\WP\Experience\Modules;

use FilesystemIterator;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;

class File_Changes extends Module {

	public const CRON_HOOK = 'bm_wpexp_check_files';

	/**
	 * Run this action after a deploy, so that the deployed files are not reported.
	 */
	public const DEPLOYED_HOOK = 'bm_wpexp_files_deployed';

	public const SNAPSHOT_OPTION = 'bm_wpexp_file_snapshot';

	protected const PHP_FILES  = '/\.ph(p[0-9]*|ps|tml?|ar|t)(\.|$)|^\.(htaccess|user\.ini)$/i';
	protected const CODE_FILES = '/\.(ph(p[0-9]*|ps|tml?|ar|t)|inc|m?js)(\.|$)|^\.(htaccess|user\.ini)$/i';

	protected const MAX_REPORTED_FILES = 50;

	public static function hooks(): void {
		// Without telemetry there is nowhere to report to.
		if ( ! Telemetry::is_enabled() ) {
			return;
		}

		add_action( 'init', [ self::class, 'schedule' ] );
		add_action( self::CRON_HOOK, [ self::class, 'check' ], 10, 0 );
		add_action( self::DEPLOYED_HOOK, static fn() => self::check( true ) );
		register_deactivation_hook( BM_WP_EXPERIENCE_FILE_PATH, [ self::class, 'unschedule' ] );
	}

	/**
	 * A network shares its files, so only its main site checks them.
	 */
	public static function schedule(): void {
		if ( is_main_site() && ! wp_next_scheduled( self::CRON_HOOK ) ) {
			// Spread out, so that all sites do not ask wordpress.org at once.
			wp_schedule_event( time() + wp_rand( 0, HOUR_IN_SECONDS ), 'daily', self::CRON_HOOK );
		}
	}

	public static function unschedule(): void {
		wp_clear_scheduled_hook( self::CRON_HOOK );
	}

	/**
	 * @param bool $is_deploy Accept changes that wordpress.org has no checksums for.
	 */
	public static function check( bool $is_deploy = false ): void {
		// An update is replacing files right now.
		if ( file_exists( ABSPATH . '.maintenance' ) ) {
			return;
		}

		wp_raise_memory_limit( 'admin' );

		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 300 );
		}

		$previous = self::load_snapshot();
		$snapshot = [];
		$summary  = [
			'first'      => null === $previous,
			'changed'    => 0,
			'unverified' => [],
			'components' => [],
		];

		foreach ( self::get_components() as $name => $component ) {
			[ 'version' => $version, 'files' => $files ] = $component;

			$known = $previous[ $name ] ?? null;
			$state = [ 'version' => $version, 'files' => $files ];

			// Sites with the same version of a plugin have the same digest.
			$summary['components'][] = [
				'name'    => $name,
				'version' => $version,
				'digest'  => hash( 'sha256', (string) wp_json_encode( $files ) ),
			];

			if ( $state === $known ) {
				$snapshot[ $name ] = $known;

				continue;
			}

			$official        = self::get_official_checksums( $component );
			$is_same_version = $known && $version === $known['version'] && ! $is_deploy;

			// Keep what we knew, and try again tomorrow.
			if ( false === $official && ! $is_same_version ) {
				$summary['unverified'][] = $name;

				if ( $known || null === $previous ) {
					$snapshot[ $name ] = $known ?? [ 'version' => null, 'files' => [] ];
				}

				continue;
			}

			$snapshot[ $name ] = $state;

			// What was the same in the last check has been reported already.
			$changed = array_diff_assoc( $files, $known['files'] ?? [] );
			$is_new  = false;

			if ( 'uploads' === $name ) {
				// The first check too, because PHP never belongs there.
				$changed = array_filter( $changed, static fn( string $file ) => self::is_suspicious_upload( $component['path'] . $file ), ARRAY_FILTER_USE_KEY );
			} elseif ( $official ) {
				$changed = array_filter( $changed, static fn( string $hash, string $file ) => ! in_array( $hash, (array) ( $official[ $file ] ?? [] ), true ), ARRAY_FILTER_USE_BOTH );
			} elseif ( ! $is_same_version ) {
				// A new version, a deploy and the first check have nothing to
				// compare with. But a new folder can be a fake plugin.
				$is_new  = null !== $previous && ! $known && ! $is_deploy;
				$changed = $is_new ? $changed : [];
			}

			if ( ! $changed ) {
				continue;
			}

			$summary['changed'] += count( $changed );

			/**
			 * Fires for each part of the site with unexpected file changes.
			 *
			 * @param array $change The part, its version, whether it is new, what it was compared with, and the files.
			 */
			do_action( 'bm_wpexp_files_changed', [
				'component'     => $name,
				'version'       => $version,
				'new'           => $is_new,
				'compared_with' => $official ? 'wordpress.org' : 'previous check',
				'count'         => count( $changed ),
				'files'         => array_slice( array_keys( $changed ), 0, self::MAX_REPORTED_FILES ),
			] );
		}

		self::save_snapshot( $snapshot );

		/**
		 * Fires when a check is done.
		 *
		 * @param array $summary Whether this was the first check, the number of changed files, and a digest of each part of the site.
		 */
		do_action( 'bm_wpexp_files_checked', $summary );
	}

	/**
	 * The parts of the site, with a hash for each code file.
	 *
	 * @return array<string, array{version: string, path: string, files: array<string, string>, checksums_url?: string}>
	 */
	protected static function get_components(): array {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';

		$content    = WP_CONTENT_DIR . '/';
		$root       = self::hash_files( ABSPATH, false );
		$is_core    = static fn( string $file ) => 'wp-config.php' !== $file && preg_match( '/^(wp-.+|index|xmlrpc)\.php$/', $file );
		$version    = wp_get_wp_version();
		$components = [
			'core'       => [
				'version'       => $version,
				'path'          => ABSPATH,
				'files'         => array_filter( $root, $is_core, ARRAY_FILTER_USE_KEY ) + self::hash_files( ABSPATH, true, 'wp-admin/' ) + self::hash_files( ABSPATH, true, 'wp-includes/' ),
				'checksums_url' => add_query_arg( [
					'version' => $version,
					'locale'  => $GLOBALS['wp_local_package'] ?? 'en_US',
				], 'https://api.wordpress.org/core/checksums/1.0/' ),
			],
			'root'       => [
				'version' => '',
				'path'    => ABSPATH,
				'files'   => array_filter( $root, static fn( string $file ) => ! $is_core( $file ), ARRAY_FILTER_USE_KEY ),
			],
			'wp-content' => [
				'version' => '',
				'path'    => $content,
				'files'   => self::hash_files( $content, false ),
			],
			'mu-plugins' => [
				'version' => '',
				'path'    => WPMU_PLUGIN_DIR . '/',
				'files'   => self::hash_files( WPMU_PLUGIN_DIR . '/', true ),
			],
			'plugins'    => [
				'version' => '',
				'path'    => WP_PLUGIN_DIR . '/',
				'files'   => self::hash_files( WP_PLUGIN_DIR . '/', false ),
			],
			'uploads'    => [
				'version' => '',
				'path'    => self::get_uploads_path(),
				'files'   => self::hash_files( self::get_uploads_path(), true, '', self::PHP_FILES ),
			],
		];

		$versions = [];

		foreach ( get_plugins() as $file => $plugin ) {
			$versions[ dirname( $file ) ] = $plugin['Version'];
		}

		// From the folders and not the list of plugins, because a folder without
		// a valid plugin in it is not in the list.
		foreach ( glob( WP_PLUGIN_DIR . '/*', GLOB_ONLYDIR ) ?: [] as $folder ) {
			$slug    = basename( $folder );
			$version = $versions[ $slug ] ?? '';

			$components[ "plugin:{$slug}" ] = [
				'version' => $version,
				'path'    => $folder . '/',
				'files'   => self::hash_files( $folder . '/', true ),
			] + ( $version ? [ 'checksums_url' => 'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode( $slug ) . '/' . rawurlencode( $version ) . '.json' ] : [] );
		}

		foreach ( glob( get_theme_root() . '/*', GLOB_ONLYDIR ) ?: [] as $folder ) {
			$components[ 'theme:' . basename( $folder ) ] = [
				'version' => (string) wp_get_theme( basename( $folder ) )->get( 'Version' ),
				'path'    => $folder . '/',
				'files'   => self::hash_files( $folder . '/', true ),
			];
		}

		return $components;
	}

	protected static function get_uploads_path(): string {
		return trailingslashit( wp_get_upload_dir()['basedir'] );
	}

	/**
	 * @return array<string, string> Hashes by path, relative to the base folder.
	 */
	protected static function hash_files( string $base, bool $is_recursive, string $folder = '', string $pattern = self::CODE_FILES ): array {
		if ( wp_is_stream( $base ) || ! is_dir( $base . $folder ) ) {
			return [];
		}

		$iterator = $is_recursive
			? new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $base . $folder, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::LEAVES_ONLY, RecursiveIteratorIterator::CATCH_GET_CHILD )
			: new FilesystemIterator( $base . $folder );

		$ignored = (array) apply_filters( 'bm_wpexp_file_changes_ignored_paths', [] );
		$hashes  = [];

		foreach ( $iterator as $path => $file ) {
			if ( ! $file->isFile() || ! preg_match( $pattern, $file->getFilename() ) ) {
				continue;
			}

			foreach ( $ignored as $ignored_path ) {
				if ( fnmatch( $ignored_path, $path ) ) {
					continue 2;
				}
			}

			$hashes[ substr( $path, strlen( $base ) ) ] = @md5_file( $path ) ?: 'unreadable';
		}

		ksort( $hashes );

		return $hashes;
	}

	/**
	 * Many plugins put empty PHP files, and .htaccess files that deny access, in
	 * the uploads folder to protect it. Those are fine.
	 */
	protected static function is_suspicious_upload( string $path ): bool {
		return match ( strtolower( basename( $path ) ) ) {
			// Makes the server run other files as PHP, or opens a protected folder.
			'.htaccess' => 1 === preg_match( '/^\s*(SetHandler|AddHandler|AddType|php_value|Require\s+all\s+granted|Allow\s+from\s+all)/im', (string) @file_get_contents( $path ) ),
			'.user.ini' => true,
			default     => ! in_array( trim( php_strip_whitespace( $path ) ), [ '', '<?php', '<?php ?>' ], true ),
		};
	}

	/**
	 * @return array<string, string|string[]>|false|null Hashes by path, null if wordpress.org has none, or false if it did not answer.
	 */
	protected static function get_official_checksums( array $component ): array|false|null {
		if ( ! isset( $component['checksums_url'] ) ) {
			return null;
		}

		$response = wp_remote_get( $component['checksums_url'], [ 'timeout' => 10 ] );
		$body     = json_decode( wp_remote_retrieve_body( $response ), true );

		if ( 404 === wp_remote_retrieve_response_code( $response ) ) {
			return null;
		}

		if ( 200 !== wp_remote_retrieve_response_code( $response ) || ! is_array( $body ) ) {
			return false;
		}

		// WordPress has one hash for each file. Plugins can have several.
		return ( $body['checksums'] ?? null ) ?: ( array_map( static fn( array $file ) => $file['md5'], $body['files'] ?? [] ) ?: null );
	}

	// ---------------------------------------------------------------------
	// Snapshot.
	// ---------------------------------------------------------------------

	/**
	 * @return array<string, array{version: ?string, files: array<string, string>}>|null Null before the first check.
	 */
	protected static function load_snapshot(): ?array {
		$snapshot = get_option( self::SNAPSHOT_OPTION );

		if ( is_string( $snapshot ) && function_exists( 'gzuncompress' ) ) {
			$snapshot = unserialize( (string) @gzuncompress( (string) base64_decode( $snapshot ) ), [ 'allowed_classes' => false ] );
		}

		return is_array( $snapshot ) ? $snapshot : null;
	}

	/**
	 * Compressed, because a site can have tens of thousands of files.
	 */
	protected static function save_snapshot( array $snapshot ): void {
		update_option( self::SNAPSHOT_OPTION, function_exists( 'gzcompress' ) ? base64_encode( (string) gzcompress( serialize( $snapshot ) ) ) : $snapshot, false );
	}
}
