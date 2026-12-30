<?php

namespace Bernskiold\WP\Experience\Tests;

use Bernskiold\WP\Experience\Modules\File_Changes;

/**
 * Runs against the files of the WordPress install that the suite uses.
 */
class FileChangesTest extends TestCase {

	private const ORIGINAL = "<?php\n/* Plugin Name: Test\nVersion: 1.0 */\n";

	private string $public;
	private string $premium;
	private string $uploads;

	/**
	 * What wordpress.org answers for the public plugin.
	 */
	private int $status = 200;

	private array $changes = [];
	private array $summary = [];

	public function set_up(): void {
		parent::set_up();

		$this->public  = WP_PLUGIN_DIR . '/bm-test-public';
		$this->premium = WP_PLUGIN_DIR . '/bm-test-premium';
		$this->uploads = wp_get_upload_dir()['basedir'] . '/bm-test';

		$this->write( "{$this->public}/plugin.php", self::ORIGINAL );
		$this->write( "{$this->premium}/plugin.php", self::ORIGINAL );

		add_filter( 'pre_http_request', function ( $response, $args, $url ) {
			$is_public = str_contains( $url, '/bm-test-public/' );

			return [
				'headers'  => [],
				'body'     => $is_public ? wp_json_encode( [ 'files' => [ 'plugin.php' => [ 'md5' => [ 'other', md5( self::ORIGINAL ) ] ] ] ] ) : '',
				'response' => [ 'code' => $is_public ? $this->status : 404, 'message' => '' ],
				'cookies'  => [],
				'filename' => null,
			];
		}, 10, 3 );

		add_action( 'bm_wpexp_files_changed', function ( array $change ) {
			$this->changes[ $change['component'] ] = $change;
		} );
		add_action( 'bm_wpexp_files_checked', function ( array $summary ) {
			$this->summary = $summary;
		} );
	}

	public function tear_down(): void {
		foreach ( [ $this->public, $this->premium, WP_PLUGIN_DIR . '/bm-test-fake', $this->uploads ] as $folder ) {
			array_map( 'unlink', glob( "{$folder}/*" ) ?: [] );
			is_dir( $folder ) && rmdir( $folder );
		}

		wp_cache_delete( 'plugins', 'plugins' );
		parent::tear_down();
	}

	private function write( string $path, string $contents ): void {
		wp_mkdir_p( dirname( $path ) );
		file_put_contents( $path, $contents );
	}

	/**
	 * @return array<string, string[]> Changed files by component.
	 */
	private function check( bool $is_deploy = false ): array {
		$this->changes = [];
		wp_cache_delete( 'plugins', 'plugins' );
		File_Changes::check( $is_deploy );

		return array_map( static fn( array $change ) => $change['files'], $this->changes );
	}

	public function test_a_clean_site_reports_nothing(): void {
		$this->assertSame( [], $this->check() );
		$this->assertTrue( $this->summary['first'] );
		$this->assertContains( 'plugin:bm-test-premium', array_column( $this->summary['components'], 'name' ) );

		$this->assertSame( [], $this->check() );
		$this->assertFalse( $this->summary['first'] );
	}

	public function test_a_public_plugin_that_was_changed_before_the_first_check_is_reported_once(): void {
		$this->write( "{$this->public}/plugin.php", self::ORIGINAL . 'eval( $x );' );
		$this->write( "{$this->public}/shell.php", '<?php' );

		$this->assertSame( [ 'plugin:bm-test-public' => [ 'plugin.php', 'shell.php' ] ], $this->check() );
		$this->assertSame( 'wordpress.org', $this->changes['plugin:bm-test-public']['compared_with'] );
		$this->assertSame( [], $this->check() );
	}

	public function test_a_changed_premium_plugin_is_reported_unless_it_has_a_new_version(): void {
		$this->check();

		$this->write( "{$this->premium}/plugin.php", self::ORIGINAL . 'eval( $x );' );
		$this->assertSame( [ 'plugin:bm-test-premium' => [ 'plugin.php' ] ], $this->check() );

		$this->write( "{$this->premium}/plugin.php", str_replace( '1.0', '1.1', self::ORIGINAL ) );
		$this->assertSame( [], $this->check() );
	}

	public function test_a_deploy_is_accepted_except_for_public_plugins(): void {
		$this->check();

		$this->write( "{$this->premium}/plugin.php", self::ORIGINAL . '// Deployed.' );
		$this->write( "{$this->public}/plugin.php", self::ORIGINAL . '// Changed.' );

		$this->assertSame( [ 'plugin:bm-test-public' => [ 'plugin.php' ] ], $this->check( true ) );
		$this->assertSame( [], $this->check() );
	}

	public function test_a_new_folder_without_a_valid_plugin_is_reported(): void {
		$this->check();
		$this->write( WP_PLUGIN_DIR . '/bm-test-fake/x.php', '<?php eval( $x );' );

		$this->assertSame( [ 'plugin:bm-test-fake' => [ 'x.php' ] ], $this->check() );
		$this->assertTrue( $this->changes['plugin:bm-test-fake']['new'] );
	}

	public function test_php_in_the_uploads_folder_is_reported_from_the_first_check(): void {
		$this->write( "{$this->uploads}/index.php", "<?php\n// Silence is golden." );
		$this->write( "{$this->uploads}/trick.php", '<?php eval( $x ); // Silence is golden.' );
		$this->write( "{$this->uploads}/photo.jpg", 'x' );
		$this->assertSame( [ 'uploads' => [ 'bm-test/trick.php' ] ], $this->check() );

		$this->write( "{$this->uploads}/late.phtml", '<?php eval( $x );' );
		$this->write( "{$this->uploads}/empty.php", '<?php' );
		$this->write( "{$this->uploads}/.htaccess", 'Deny from all' );
		$this->assertSame( [ 'uploads' => [ 'bm-test/late.phtml' ] ], $this->check( true ) );

		$this->write( "{$this->uploads}/.htaccess", 'AddType application/x-httpd-php .jpg' );
		$this->assertSame( [ 'uploads' => [ 'bm-test/.htaccess' ] ], $this->check() );
		unlink( "{$this->uploads}/.htaccess" );
	}

	public function test_an_outage_at_wordpress_org_hides_nothing(): void {
		$this->status = 503;
		$this->write( "{$this->public}/plugin.php", self::ORIGINAL . 'eval( $x );' );

		$this->assertSame( [], $this->check() );
		$this->assertSame( [ 'plugin:bm-test-public' ], $this->summary['unverified'] );

		$this->status = 200;
		$this->assertSame( [ 'plugin:bm-test-public' => [ 'plugin.php' ] ], $this->check() );
	}

	public function test_ignored_paths_are_left_out(): void {
		add_filter( 'bm_wpexp_file_changes_ignored_paths', static fn() => [ '*/bm-test-premium/cache-*' ] );
		$this->check();
		$this->write( "{$this->premium}/cache-1.php", '<?php' );

		$this->assertSame( [], $this->check() );
	}
}
