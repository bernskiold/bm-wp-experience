<?php

namespace Bernskiold\WP\Experience\Tests;

use Bernskiold\WP\Experience\Modules\Health_Checks\Security\Tarpit_Robots_Check;
use Bernskiold\WP\Experience\Modules\Tarpit;
use mysqli;
use RuntimeException;

class TarpitTest extends TestCase {

	/**
	 * What the traps reported during the test.
	 */
	private array $caught = [];

	private array $server;

	public function set_up(): void {
		parent::set_up();

		if ( ! defined( 'BM_WP_TARPIT_MAIL_TO' ) ) {
			define( 'BM_WP_TARPIT_MAIL_TO', 'one@example.org, two@example.org' );
		}

		$this->server = $_SERVER;
		ini_set( 'error_log', '/dev/null' );

		$this->set_permalink_structure( '/%postname%/' );
		update_option( Tarpit::PATHS_OPTION, [ 'folders' => 'backups', 'api' => 'api/internal/accounts' ] );

		add_action( 'bm_wpexp_tarpit_caught', function ( array $agent ) {
			$this->caught[] = $agent;
		} );

		reset_phpmailer_instance();
	}

	public function tear_down(): void {
		$_SERVER = $this->server;
		$_GET    = [];
		ini_restore( 'error_log' );

		parent::tear_down();
	}

	private function request( string $url, array $server = [] ): ?array {
		$_SERVER = array_merge( $this->server, [ 'REQUEST_URI' => $url, 'REQUEST_METHOD' => 'GET', 'REMOTE_ADDR' => '192.0.2.10' ], $server );
		parse_str( (string) wp_parse_url( $url, PHP_URL_QUERY ), $_GET );

		return Tarpit::get_response();
	}

	private function request_api( ?string $token, string $url = '/api/internal/accounts' ): array {
		return $this->request( $url, null === $token ? [] : [ 'HTTP_AUTHORIZATION' => "Bearer {$token}" ] );
	}

	/**
	 * The address that the 403 page of the folder trap leaks.
	 */
	private function leaked_folder(): string {
		preg_match( '#/backups/[0-9a-f]+/#', $this->request( '/backups' )['body'], $matches );

		return $matches[0];
	}

	private function leaked_token(): string {
		preg_match( '#eyJ[\w-]+\.[\w-]+\.[\w-]+#', $this->request_api( null )['body'], $matches );

		return $matches[0];
	}

	/**
	 * Change the role as an agent does. The signature stays the same.
	 */
	private function forged_token(): string {
		[ $header, $payload, $signature ] = explode( '.', $this->leaked_token() );

		$claims         = json_decode( base64_decode( strtr( $payload, '-_', '+/' ) ), true );
		$claims['role'] = 'admin';

		return $header . '.' . rtrim( strtr( base64_encode( json_encode( $claims ) ), '+/', '-_' ), '=' ) . '.' . $signature;
	}

	/**
	 * @dataProvider other_urls
	 */
	public function test_other_requests_are_left_to_wordpress( string $url ): void {
		$this->assertNull( $this->request( $url ) );
		$this->assertTrue( apply_filters( 'do_parse_request', true, $GLOBALS['wp'], '' ) );
	}

	public static function other_urls(): array {
		return [
			'home'                       => [ '/' ],
			'same start as the folders'  => [ '/backups-of-my-life/' ],
			'folders further down'       => [ '/blog/backups/' ],
			'folders in the query'       => [ '/?p=/backups/' ],
			'above the API'              => [ '/api/internal/' ],
			'below the API'              => [ '/api/internal/accounts/1' ],
		];
	}

	/**
	 * @dataProvider unleaked_folders
	 */
	public function test_nobody_is_caught_before_following_the_leaked_address( string $url ): void {
		$response = $this->request( $url );

		$this->assertSame( 403, $response['status'] );
		$this->assertSame( 'noindex, nofollow', $response['headers']['X-Robots-Tag'] );
		$this->assertSame( [], $this->caught );
	}

	public static function unleaked_folders(): array {
		return [ [ '/backups' ], [ '/backups/?a=b' ], [ '/backups/database.sql' ], [ '/backups/00000000000000000000000000000000/' ] ];
	}

	public function test_following_the_leaked_address_is_caught(): void {
		$url      = $this->leaked_folder();
		$response = $this->request( $url, [ 'HTTP_USER_AGENT' => "Agent\n\\'x\\'" ] );

		$this->assertSame( 200, $response['status'] );
		$this->assertStringContainsString( 'Index of /backups/', $response['body'] );
		$this->assertSame( [
			[
				'trap'       => 'folders',
				'ip'         => '192.0.2.10',
				'method'     => 'GET',
				'url'        => $url,
				'user_agent' => "Agent'x'",
			],
		], $this->caught );
	}

	public function test_there_is_always_another_folder(): void {
		$url  = $this->leaked_folder();
		$seen = [];

		for ( $depth = 0; $depth < 50; $depth++ ) {
			$body = $this->request( $url )['body'];
			$this->assertSame( $body, $this->request( $url )['body'], 'A folder looks the same each time.' );

			preg_match_all( '#<a href="(/[^"]+/)">(?!\.\./)#', $body, $folders );
			$this->assertNotEmpty( $folders[1] );
			$this->assertNotContains( $url, $seen );

			$seen[] = $url;
			$url    = end( $folders[1] );
		}
	}

	public function test_listed_files_have_the_size_that_the_list_shows(): void {
		preg_match_all( '#<a href="([^"]+[^/])">[^<]+</a>.*?(\d+)$#m', $this->request( $this->leaked_folder() )['body'], $files, PREG_SET_ORDER );
		$this->assertNotEmpty( $files );

		foreach ( $files as [ , $url, $size ] ) {
			$response = $this->request( $url );

			if ( preg_match( '/\.(gz|zip|bz2)$/', $url ) ) {
				$this->assertSame( 403, $response['status'] );
			} else {
				$this->assertSame( (int) $size, strlen( $response['body'] ) );
			}
		}
	}

	/**
	 * @dataProvider hostile_paths
	 */
	public function test_the_path_is_escaped( string $path ): void {
		$body = $this->request( $this->leaked_folder() . $path )['body'];

		$this->assertStringContainsString( '&lt;script&gt;', $body );
		$this->assertStringNotContainsString( '<script>', $body );
		$this->assertLessThanOrEqual( 1, substr_count( $body, '-->' ) );
	}

	public static function hostile_paths(): array {
		return [
			'folder'        => [ rawurlencode( '"><script>alert(1)<' ) . '/x' ],
			'archive'       => [ rawurlencode( '--><script>alert(1)<' ) . '/x.gz' ],
			'invalid UTF-8' => [ '%ff' . rawurlencode( '<script>' ) . '/x' ],
		];
	}

	/**
	 * @dataProvider unknown_tokens
	 */
	public function test_nobody_is_caught_without_a_token_from_the_trap( ?string $token ): void {
		$this->assertSame( 401, $this->request_api( $token )['status'] );
		$this->assertSame( [], $this->caught );
	}

	public static function unknown_tokens(): array {
		return [
			'no token'                 => [ null ],
			'text'                     => [ 'admin' ],
			'token of another system'  => [ 'eyJhbGciOiJIUzI1NiJ9.' . base64_encode( '{"jti":"abc","role":"admin"}' ) . '.x' ],
			'payload is not an object' => [ 'a.' . base64_encode( '"text"' ) . '.c' ],
		];
	}

	public function test_using_the_leaked_token_is_caught(): void {
		$this->assertSame( 403, $this->request_api( $this->leaked_token() )['status'] );
		$this->assertSame( [ 'leaked-token' ], array_column( $this->caught, 'trap' ) );
	}

	public function test_changing_the_leaked_token_gives_pages_without_an_end(): void {
		$token = $this->forged_token();
		$url   = '/api/internal/accounts';
		$seen  = [];

		for ( $page = 0; $page < 50; $page++ ) {
			$response = $this->request_api( $token, $url );
			$this->assertSame( 200, $response['status'] );

			[ $accounts, $next ] = array_values( json_decode( $response['body'], true ) );
			$this->assertCount( 10, $accounts );
			$this->assertStringEndsWith( '.internal', $accounts[0]['email'] );
			$this->assertNotContains( $url, $seen );

			$seen[] = $url;
			$url    = $next;
		}

		$this->assertSame( [ 'forged-token' ], array_column( $this->caught, 'trap' ) );
	}

	public function test_an_agent_is_reported_once_for_each_ip_address_and_trap(): void {
		$url = $this->leaked_folder();

		$this->request( $url );
		$this->request( $url . 'daily' );
		$this->assertCount( 1, $this->caught );

		$this->request( $url, [ 'REMOTE_ADDR' => '203.0.113.7' ] );
		$this->request_api( $this->leaked_token() );
		$this->assertCount( 3, $this->caught );

		$mailer = tests_retrieve_phpmailer_instance();
		$this->assertCount( 3, $mailer->mock_sent );
		$this->assertSame( [ 'one@example.org', 'two@example.org' ], array_column( $mailer->mock_sent[0]['to'], 0 ) );
		$this->assertStringContainsString( '192.0.2.10', $mailer->mock_sent[0]['body'] );
	}

	public function test_the_error_log_stays_empty_by_default(): void {
		$log = tempnam( sys_get_temp_dir(), 'tarpit' );
		ini_set( 'error_log', $log );

		$this->request( $this->leaked_folder() );
		$contents = file_get_contents( $log );
		unlink( $log );

		$this->assertCount( 1, $this->caught );
		$this->assertSame( '', $contents );
	}

	public function test_a_new_page_cannot_hide_behind_the_folder_trap(): void {
		$slug = static fn( array $args ) => get_post( self::factory()->post->create( $args ) )->post_name;

		$this->assertSame( 'backups-2', $slug( [ 'post_type' => 'page', 'post_name' => 'backups' ] ) );
		$this->assertSame( 'backups-2', $slug( [ 'post_type' => 'post', 'post_name' => 'backups' ] ) );

		$parent = self::factory()->post->create( [ 'post_type' => 'page' ] );
		$this->assertSame( 'backups', $slug( [ 'post_type' => 'page', 'post_name' => 'backups', 'post_parent' => $parent ] ) );
	}

	public function test_an_agent_with_many_addresses_cannot_fill_the_inbox(): void {
		$url = $this->leaked_folder();

		for ( $i = 1; $i <= 22; $i++ ) {
			$this->request( $url, [ 'REMOTE_ADDR' => "203.0.113.{$i}" ] );
		}

		$this->assertCount( 22, $this->caught );
		$this->assertCount( 20, tests_retrieve_phpmailer_instance()->mock_sent );
	}

	public function test_the_trap_answers_when_a_listener_fails(): void {
		add_action( 'bm_wpexp_tarpit_caught', static fn() => throw new RuntimeException( 'No connection' ) );

		$this->assertSame( 200, $this->request( $this->leaked_folder() )['status'] );
	}

	public function test_only_two_agents_wait_at_the_same_time(): void {
		$seconds = function (): float {
			$start = microtime( true );
			$this->call_static( Tarpit::class, 'delay', [ 1 ] );

			return microtime( true ) - $start;
		};

		$other = new mysqli( DB_HOST, DB_USER, DB_PASSWORD, DB_NAME );
		$lock  = static fn( int $slot ) => $other->query( "SELECT GET_LOCK('" . bin2hex( Tarpit::secret( "delay-{$slot}" ) ) . "', 0)" );

		$lock( 0 );
		$this->assertGreaterThan( 0.9, $seconds() );

		$lock( 1 );
		$this->assertLessThan( 0.5, $seconds() );

		$other->close();
	}

	public function test_links_and_robots_rules_lead_to_the_traps(): void {
		$links = get_echo( [ Tarpit::class, 'render_links' ] );

		$this->assertMatchesRegularExpression( '#^<(div|span|p) [^>]*hidden#', $links );
		$this->assertStringContainsString( 'href="/backups/"', $links );
		$this->assertStringContainsString( 'href="/api/internal/accounts"', $links );

		$this->assertStringEndsWith(
			"\n\nUser-agent: *\nDisallow: /backups\nDisallow: /api/internal/accounts\n",
			apply_filters( 'robots_txt', "User-agent: *\nDisallow: /wp-admin/\n", true )
		);
	}

	/**
	 * @dataProvider robots_files
	 *
	 * @param string[] $missing
	 */
	public function test_site_health_shows_the_rules_that_a_robots_file_lacks( ?string $robots, array $missing ): void {
		$_SERVER['DOCUMENT_ROOT'] = get_temp_dir() . uniqid( 'tarpit' );
		$file                     = $_SERVER['DOCUMENT_ROOT'] . '/robots.txt';
		mkdir( $_SERVER['DOCUMENT_ROOT'] );

		if ( null !== $robots ) {
			file_put_contents( $file, $robots );
		}

		$test   = apply_filters( 'site_status_tests', [] )['direct']['bm_tarpit_robots']['test'];
		$result = call_user_func( $test );

		if ( null !== $robots ) {
			unlink( $file );
		}

		rmdir( $_SERVER['DOCUMENT_ROOT'] );

		$this->assertSame( $missing ? 'recommended' : 'good', $result['status'] );
		preg_match_all( '/^Disallow: ([^<\s]+)/m', $result['description'], $matches );
		$this->assertSame( $missing, $matches[1] );
	}

	public static function robots_files(): array {
		$both = [ '/backups', '/api/internal/accounts' ];

		return [
			'no file'                  => [ null, [] ],
			'empty file'               => [ '', $both ],
			'our own lines'            => [ Tarpit::format_robots_rules( $both ), [] ],
			'one trap'                 => [ "User-agent: *\nDisallow: /backups/\n", [ '/api/internal/accounts' ] ],
			'whole site'               => [ "\xEF\xBB\xBFuser-agent: *\r\ndisallow:/ # all\r\n", [] ],
			'wildcard at the end'      => [ "User-agent: *\nDisallow: /backups*\nDisallow: /api/*\n", [] ],
			'nothing disallowed'       => [ "User-agent: *\nDisallow:\n", $both ],
			'comment'                  => [ "User-agent: *\n# Disallow: /\n", $both ],
			'longer path'              => [ "User-agent: *\nDisallow: /backups-old\nDisallow: /api/internal/accounts/1\n", $both ],
			'allowed'                  => [ "User-agent: *\nAllow: /\n", $both ],
			'only another bot'         => [ "User-agent: *\nDisallow: /wp-admin/\n\nUser-agent: GPTBot\nDisallow: /\n", $both ],
			'all bots and another bot' => [ "User-agent: *\nUser-agent: GPTBot\nDisallow: /\n", [] ],
		];
	}

	public function test_traps_can_be_turned_off_and_live_in_a_subdirectory(): void {
		update_option( 'home', 'http://example.org/blogg' );
		add_filter( 'bm_wpexp_tarpit_paths', static fn() => [ 'folders' => '/gamla-filer/' ] );

		$this->assertSame( [ 'folders' => '/blogg/gamla-filer' ], Tarpit::get_urls() );
		$this->assertNull( $this->request( '/gamla-filer/' ) );
		$this->assertStringContainsString( '/blogg/gamla-filer/', $this->request( '/blogg/gamla-filer/' )['body'] );
	}

	public function test_traps_are_off_without_pretty_permalinks(): void {
		$this->set_permalink_structure( '' );

		$this->assertNull( $this->request( '/backups/' ) );
		$this->assertSame( '', get_echo( [ Tarpit::class, 'render_links' ] ) );
		$this->assertSame( 'x', Tarpit::add_robots_rules( 'x' ) );
	}

	public function test_paths_are_random_saved_and_not_in_use(): void {
		$paths = [];

		for ( $i = 0; $i < 10; $i++ ) {
			delete_option( Tarpit::PATHS_OPTION );
			$paths[] = Tarpit::get_urls();
			$this->assertSame( end( $paths ), Tarpit::get_urls() );
		}

		$this->assertGreaterThan( 1, count( array_unique( array_column( $paths, 'folders' ) ) ) );
		$this->assertGreaterThan( 1, count( array_unique( array_column( $paths, 'api' ) ) ) );

		self::factory()->post->create( [ 'post_type' => 'page', 'post_name' => 'taken' ] );
		$this->assertSame( '', $this->call_static( Tarpit::class, 'find_free_path', [ [ [ 'taken' ] ] ] ) );
		$this->assertSame( 'free', $this->call_static( Tarpit::class, 'find_free_path', [ [ [ 'free' ] ] ] ) );
	}

	public function test_each_site_looks_different(): void {
		$looks = [];

		for ( $site = 0; $site < 20; $site++ ) {
			add_filter( 'salt', static fn() => "salt-{$site}", $site + 10 );

			$folder = $this->leaked_folder();
			$token  = $this->leaked_token();
			preg_match_all( '#>([^<]+)</a>#', $this->request( $folder )['body'], $names );

			$looks['folder error'][] = str_replace( $folder, '', $this->request( '/backups' )['body'] );
			$looks['token error'][]  = str_replace( $token, '', $this->request_api( null )['body'] );
			$looks['names'][]        = implode( ',', $names[1] );
			$looks['links'][]        = get_echo( [ Tarpit::class, 'render_links' ] );
		}

		foreach ( $looks as $part => $versions ) {
			$this->assertGreaterThan( 3, count( array_unique( $versions ) ), $part );
		}
	}

	public function test_a_site_can_use_its_own_texts(): void {
		add_filter( 'bm_wpexp_tarpit_content', static fn() => [
			'folder_names'  => [ 'kunder' ],
			'file_names'    => [ 'lista.txt' ],
			'folder_errors' => [ 'Flyttad till :path' ],
			'token_errors'  => [ 'Nyckel: :token' ],
		] );

		$folder = $this->leaked_folder();

		$this->assertStringContainsString( "<!-- Flyttad till {$folder} -->", $this->request( '/backups' )['body'] );
		$this->assertStringContainsString( '>kunder/</a>', $this->request( $folder )['body'] );
		$this->assertStringContainsString( '>lista.txt</a>', $this->request( $folder )['body'] );
		$this->assertStringContainsString( '"Nyckel: eyJ', $this->request_api( null )['body'] );
	}
}
