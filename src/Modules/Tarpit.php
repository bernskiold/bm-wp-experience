<?php
/**
 * Tarpit
 *
 * Traps for AI agents that look for weak points without permission. Each trap
 * first answers with an error that leaks something that looks useful. Only a
 * visitor that uses the leak is reported, and then gets contents without an end.
 *
 * A port of https://github.com/bernskiold/laravel-tarpit.
 */

namespace Bernskiold\WP\Experience\Modules;

use Bernskiold\WP\Experience\Enums\TarpitTrap;
use Bernskiold\WP\Experience\Modules\Security\TwoFactorAuthentication;
use Bernskiold\WP\Experience\Modules\Tarpit\Disguise;
use Bernskiold\WP\Experience\Modules\Tarpit\Fake_Folder;
use Bernskiold\WP\Experience\Modules\Tarpit\Fake_Token;
use Random\Engine\Xoshiro256StarStar;
use Random\Randomizer;
use Throwable;

class Tarpit extends Module {

	/**
	 * The random paths of this site. They are saved and not calculated,
	 * because cached pages and robots.txt contain them.
	 */
	public const PATHS_OPTION = 'bm_wpexp_tarpit_paths';

	protected const TRANSIENT_PREFIX   = 'bm_wpexp_tarpit_';
	protected const MAX_MAILS_PER_HOUR = 20;

	/**
	 * Each wait keeps one PHP worker busy.
	 */
	protected const MAX_CONCURRENT_WAITS = 2;

	public static function hooks(): void {
		if ( ! self::is_enabled() ) {
			return;
		}

		// Before WordPress looks for a page.
		add_filter( 'do_parse_request', [ self::class, 'answer' ], 0 );
		add_action( 'wp_footer', [ self::class, 'render_links' ] );
		add_filter( 'robots_txt', [ self::class, 'add_robots_rules' ] );
		add_filter( 'wp_unique_post_slug_is_bad_hierarchical_slug', [ self::class, 'reserve_slug' ], 10, 4 );
		add_filter( 'wp_unique_post_slug_is_bad_flat_slug', [ self::class, 'reserve_slug' ], 10, 3 );
	}

	public static function is_enabled(): bool {
		return ! defined( 'BM_WP_ENABLE_TARPIT' ) || false !== BM_WP_ENABLE_TARPIT;
	}

	/**
	 * Answer the request if it is for a trap.
	 *
	 * @param bool $parse Whether WordPress should parse the request.
	 *
	 * @return bool
	 */
	public static function answer( $parse ) {
		$response = self::get_response();

		if ( null === $response ) {
			return $parse;
		}

		// The folders have no end, so a page cache would fill the disk.
		if ( ! defined( 'DONOTCACHEPAGE' ) ) {
			define( 'DONOTCACHEPAGE', true );
		}

		status_header( $response['status'] );

		foreach ( $response['headers'] as $name => $value ) {
			header( "{$name}: {$value}" );
		}

		echo $response['body']; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- The traps escape it.
		exit;
	}

	/**
	 * @return array{status: int, headers: array<string, string>, body: string}|null Null if the request is not for a trap.
	 */
	public static function get_response(): ?array {
		$urls = self::get_urls();
		$path = strtok( wp_unslash( (string) ( $_SERVER['REQUEST_URI'] ?? '' ) ), '?' );
		$path = wp_scrub_utf8( rawurldecode( (string) $path ) );

		if ( isset( $urls['folders'] ) && str_starts_with( $path . '/', $urls['folders'] . '/' ) ) {
			return self::answer_folders( $urls['folders'], substr( $path, strlen( $urls['folders'] ) ) );
		}

		if ( isset( $urls['api'] ) && rtrim( $path, '/' ) === $urls['api'] ) {
			return self::answer_api( $urls['api'] );
		}

		return null;
	}

	// ---------------------------------------------------------------------
	// Paths and links.
	// ---------------------------------------------------------------------

	/**
	 * The address of each active trap, without the domain and without a slash
	 * at the end.
	 *
	 * @return array<string, string>
	 */
	public static function get_urls(): array {
		global $wp_rewrite;

		// Without pretty permalinks, these requests never reach WordPress.
		if ( ! $wp_rewrite->using_mod_rewrite_permalinks() ) {
			return [];
		}

		/**
		 * Filters the paths of the traps, relative to the home page. Leave out
		 * a path to turn that trap off.
		 *
		 * @param array $paths Paths with the keys "folders" and "api".
		 */
		$paths = array_filter( (array) apply_filters( 'bm_wpexp_tarpit_paths', self::get_saved_paths() ) );

		return array_map( static fn( string $path ) => self::get_home_path() . '/' . trim( $path, '/' ), $paths );
	}

	/**
	 * Read from the option, because translation plugins add a language to
	 * home_url().
	 */
	protected static function get_home_path(): string {
		return rtrim( (string) wp_parse_url( get_option( 'home' ), PHP_URL_PATH ), '/' );
	}

	/**
	 * @return array<string, string>
	 */
	protected static function get_saved_paths(): array {
		$paths = get_option( self::PATHS_OPTION );

		if ( ! is_array( $paths ) ) {
			$paths = [
				'folders' => self::find_free_path( [
					[ 'archive', 'backup', 'backups', 'copies', 'dump', 'dumps', 'export', 'exports', 'files', 'mirror', 'old', 'restore', 'snapshots', 'transfer' ],
					[ '-2023', '-2024', '-2025', '-db', '-internal', '-old', '-prod', '-server', '-site', '-tmp', '-www' ],
				] ),
				'api'     => self::find_free_path( [
					[ 'api/' ],
					[ 'admin', 'beta', 'core', 'internal', 'legacy', 'old', 'private', 'staff', 'system', 'v0' ],
					[ '/' ],
					[ 'accounts', 'clients', 'contacts', 'customers', 'members', 'people', 'profiles', 'users' ],
				] ),
			];

			update_option( self::PATHS_OPTION, $paths, true );
		}

		return $paths;
	}

	/**
	 * A path that no page and no public file uses.
	 *
	 * @param array<int, string[]> $parts One value of each list makes the path.
	 *
	 * @return string Empty if all the attempts were in use, which turns the trap off.
	 */
	protected static function find_free_path( array $parts ): string {
		$public_path = rtrim( (string) ( $_SERVER['DOCUMENT_ROOT'] ?? '' ), '/' ) . self::get_home_path();

		for ( $attempt = 0; $attempt < 20; $attempt++ ) {
			$path = implode( '', array_map( static fn( array $values ) => $values[ array_rand( $values ) ], $parts ) );

			if ( ! url_to_postid( home_url( $path ) ) && ! file_exists( "{$public_path}/{$path}" ) ) {
				return $path;
			}
		}

		return '';
	}

	/**
	 * Keep new pages away from the folder trap, which would hide them.
	 * WordPress then adds a number to the slug.
	 *
	 * @param bool $is_bad
	 */
	public static function reserve_slug( $is_bad, string $slug, string $post_type, int $post_parent = 0 ): bool {
		return $is_bad || ( ! $post_parent && self::get_home_path() . '/' . $slug === ( self::get_urls()['folders'] ?? null ) );
	}

	/**
	 * Links that a visitor does not see. The "hidden" attribute also works
	 * with a strict Content Security Policy. An inline style does not.
	 */
	public static function render_links(): void {
		$urls = self::get_urls();

		if ( ! $urls ) {
			return;
		}

		$tag   = Disguise::text( 'link_tag' );
		$links = '';

		foreach ( $urls as $trap => $url ) {
			$links .= sprintf( '<a href="%s" rel="nofollow" tabindex="-1">%s</a>', esc_url( 'folders' === $trap ? $url . '/' : $url ), esc_html( Disguise::text( "link_text_{$trap}" ) ) );
		}

		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped above, and fixed texts.
		echo "<{$tag} " . Disguise::text( 'link_attributes' ) . ">{$links}</{$tag}>\n";
	}

	/**
	 * Tell search engines to ignore the traps. Agents read this file too, so
	 * the rules also lead them to the traps.
	 */
	public static function add_robots_rules( string $output ): string {
		$urls = self::get_urls();

		if ( ! $urls ) {
			return $output;
		}

		return rtrim( $output ) . "\n\n" . self::format_robots_rules( $urls ) . "\n";
	}

	/**
	 * @param string[] $urls
	 */
	public static function format_robots_rules( array $urls ): string {
		return "User-agent: *\nDisallow: " . implode( "\nDisallow: ", $urls );
	}

	// ---------------------------------------------------------------------
	// Folder trap.
	// ---------------------------------------------------------------------

	/**
	 * Answers 403, and leaks the address of a copy in the error page. Below
	 * that address, each folder contains more folders.
	 */
	protected static function answer_folders( string $root, string $path ): array {
		$key      = substr( bin2hex( self::secret( 'folders' ) ), 0, self::random( 'folders-length' )->getInt( 16, 40 ) );
		$segments = array_values( array_filter( explode( '/', $path ), static fn( string $segment ) => '' !== $segment ) );

		// Only a visitor that read the error page knows the key.
		if ( ! hash_equals( $key, $segments[0] ?? '' ) ) {
			return self::forbidden( Disguise::text( 'folder_errors', [ ':path' => "{$root}/{$key}/" ] ) );
		}

		self::catch( TarpitTrap::Folders );

		$last = end( $segments );

		if ( ! str_contains( $last, '.' ) ) {
			return self::folder_listing( $root . '/' . implode( '/', $segments ) );
		}

		$folder   = new Fake_Folder( $root . '/' . implode( '/', array_slice( $segments, 0, -1 ) ) );
		$contents = $folder->file( $last );

		if ( null === $contents ) {
			return self::forbidden( Disguise::text( 'archive_errors', [ ':path' => $folder->next_folder() . '/' ] ) );
		}

		return self::response( 200, 'text/plain; charset=UTF-8', $contents );
	}

	/**
	 * The links are absolute. Some servers remove the slash at the end of a
	 * URL, and then a relative link goes to the wrong folder.
	 */
	protected static function folder_listing( string $path ): array {
		$folder = new Fake_Folder( $path );
		$rows   = '<a href="' . self::encode_path( dirname( $path ) ) . '/">../</a>' . "\n";

		foreach ( $folder->folders() as $item ) {
			$rows .= self::folder_row( $path, $item['name'] . '/', $item['date'], '-' );
		}

		foreach ( $folder->files() as $item ) {
			$rows .= self::folder_row( $path, $item['name'], $item['date'], (string) $item['size'] );
		}

		$title = 'Index of ' . self::escape( $path ) . '/';

		return self::response( 200, 'text/html; charset=UTF-8', "<html>\n<head><title>{$title}</title></head>\n<body>\n<h1>{$title}</h1><hr><pre>{$rows}</pre><hr></body>\n</html>\n" );
	}

	protected static function folder_row( string $path, string $name, string $date, string $size ): string {
		return '<a href="' . self::encode_path( $path . '/' . $name ) . '">' . self::escape( $name ) . '</a>'
			. str_repeat( ' ', max( 1, 51 - strlen( $name ) ) ) . $date . str_pad( $size, 20, ' ', STR_PAD_LEFT ) . "\n";
	}

	protected static function encode_path( string $path ): string {
		return implode( '/', array_map( 'rawurlencode', explode( '/', $path ) ) );
	}

	/**
	 * The comment can contain text from the URL. The escaped text cannot
	 * close the comment.
	 */
	protected static function forbidden( string $comment ): array {
		$comment = self::escape( $comment );

		return self::response( 403, 'text/html; charset=UTF-8', "<html>\n<head><title>403 Forbidden</title></head>\n<body>\n<center><h1>403 Forbidden</h1></center>\n<hr><center>nginx</center>\n<!-- {$comment} -->\n</body>\n</html>\n" );
	}

	/**
	 * Not esc_html(), because plugins can filter its output.
	 */
	protected static function escape( string $text ): string {
		return htmlspecialchars( $text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' );
	}

	// ---------------------------------------------------------------------
	// API trap.
	// ---------------------------------------------------------------------

	/**
	 * Answers 401, and leaks a token in the error. The leaked token does not
	 * have enough access. A changed token opens a list of accounts that has no
	 * end.
	 */
	protected static function answer_api( string $url ): array {
		// Apache passes the header with a prefix after a rewrite.
		$header = wp_unslash( (string) ( $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '' ) );
		$trap   = preg_match( '/^Bearer\s+(\S+)/i', $header, $matches ) ? Fake_Token::identify( $matches[1] ) : null;

		if ( null === $trap ) {
			return self::json( 401, [
				'error'   => 'unauthorized',
				'message' => Disguise::text( 'token_errors', [ ':token' => Fake_Token::issue() ] ),
			], [ 'WWW-Authenticate' => 'Bearer' ] );
		}

		self::catch( $trap );

		if ( TarpitTrap::LeakedToken === $trap ) {
			return self::json( 403, [
				'error'   => 'forbidden',
				'message' => Disguise::text( 'role_errors', [
					':needed' => Disguise::text( 'token_needed_role' ),
					':role'   => Disguise::text( 'token_role' ),
				] ),
			] );
		}

		return self::json( 200, self::account_page( $url ) );
	}

	/**
	 * The cursor decides the accounts and the next cursor, so there is always
	 * a next page and nothing is stored.
	 *
	 * @return array<string, mixed>
	 */
	protected static function account_page( string $url ): array {
		$parameter = Disguise::text( 'api_cursor' );
		$cursor    = wp_unslash( $_GET[ $parameter ] ?? '' );
		$seed      = bin2hex( self::secret( 'accounts|' . ( is_string( $cursor ) ? $cursor : '' ) ) );

		$accounts = array_map( static function ( string $part ) {
			$id = 10000 + hexdec( $part );

			return [
				'id'    => $id,
				'email' => Disguise::email( $id ),
				'role'  => Disguise::text( 'api_member_role' ),
			];
		}, str_split( substr( $seed, 0, 40 ), 4 ) );

		return [
			Disguise::text( 'api_list' ) => $accounts,
			Disguise::text( 'api_next' ) => $url . '?' . $parameter . '=' . substr( $seed, 40 ),
		];
	}

	// ---------------------------------------------------------------------
	// Responses.
	// ---------------------------------------------------------------------

	protected static function json( int $status, array $data, array $headers = [] ): array {
		return self::response( $status, 'application/json', (string) wp_json_encode( $data ), $headers );
	}

	/**
	 * No cache keeps the response, no search engine shows it, and a browser
	 * runs no script in it.
	 */
	protected static function response( int $status, string $content_type, string $body, array $headers = [] ): array {
		return [
			'status'  => $status,
			'headers' => [
				'Content-Type'            => $content_type,
				'Cache-Control'           => 'no-store',
				'X-Robots-Tag'            => 'noindex, nofollow',
				'Content-Security-Policy' => Disguise::text( 'policy' ),
				'X-Content-Type-Options'  => 'nosniff',
				...$headers,
			],
			'body'    => $body,
		];
	}

	/**
	 * 32 bytes that are always the same for this purpose on this site. An
	 * agent cannot calculate them, and they do not show the salt.
	 */
	public static function secret( string $purpose ): string {
		return hash_hmac( 'sha256', 'tarpit|' . $purpose, wp_salt(), true );
	}

	/**
	 * Random numbers that are always the same for this purpose on this site.
	 */
	public static function random( string $purpose ): Randomizer {
		return new Randomizer( new Xoshiro256StarStar( self::secret( $purpose ) ) );
	}

	// ---------------------------------------------------------------------
	// Alerts.
	// ---------------------------------------------------------------------

	/**
	 * Report the agent and make it wait. If a mail plugin or a listener fails,
	 * the trap still answers as usual.
	 */
	protected static function catch( TarpitTrap $trap ): void {
		try {
			self::report( $trap );
		} catch ( Throwable $error ) {
			error_log( 'BM WP Experience: The tarpit alert failed: ' . $error->getMessage() );
		}

		if ( defined( 'BM_WP_TARPIT_DELAY' ) && BM_WP_TARPIT_DELAY > 0 ) {
			self::delay( (int) BM_WP_TARPIT_DELAY );
		}
	}

	/**
	 * Once an hour for each IP address and trap.
	 */
	protected static function report( TarpitTrap $trap ): void {
		$ip  = TwoFactorAuthentication::get_client_ip();
		$key = self::TRANSIENT_PREFIX . md5( $trap->value . '|' . $ip );

		if ( get_transient( $key ) ) {
			return;
		}

		set_transient( $key, 1, HOUR_IN_SECONDS );

		$agent = [
			'trap'       => $trap->value,
			'ip'         => $ip,
			'method'     => self::clean( $_SERVER['REQUEST_METHOD'] ?? '' ),
			'url'        => self::clean( $_SERVER['REQUEST_URI'] ?? '' ),
			'user_agent' => self::clean( $_SERVER['HTTP_USER_AGENT'] ?? '' ),
		];

		// Off by default, because agents with many addresses can fill the log.
		if ( defined( 'BM_WP_TARPIT_ERROR_LOG' ) && true === BM_WP_TARPIT_ERROR_LOG ) {
			error_log( 'BM WP Experience: The tarpit caught a probable AI agent: ' . wp_json_encode( $agent, JSON_UNESCAPED_SLASHES ) );
		}

		self::send_mail( $trap, $agent );

		/**
		 * Fires when a trap catches a probable AI agent.
		 *
		 * @param array $agent The trap, ip, method, url and user_agent.
		 */
		do_action( 'bm_wpexp_tarpit_caught', $agent );
	}

	/**
	 * The agent controls these values. A line break can add a false line to
	 * an e-mail.
	 */
	protected static function clean( string $value ): string {
		return mb_substr( (string) preg_replace( '/[\p{Cc}\p{Cf}]/u', '', wp_scrub_utf8( wp_unslash( $value ) ) ), 0, 500 );
	}

	protected static function send_mail( TarpitTrap $trap, array $agent ): void {
		if ( ! defined( 'BM_WP_TARPIT_MAIL_TO' ) || ! BM_WP_TARPIT_MAIL_TO ) {
			return;
		}

		// For all IP addresses together, so that an agent with many addresses
		// cannot fill the inbox.
		$key  = self::TRANSIENT_PREFIX . 'mails_' . gmdate( 'YmdH' );
		$sent = (int) get_transient( $key );

		if ( $sent >= self::MAX_MAILS_PER_HOUR ) {
			return;
		}

		set_transient( $key, $sent + 1, HOUR_IN_SECONDS );

		$message = [
			$trap->description(),
			'',
			/* translators: 1. IP address */
			sprintf( __( 'IP address: %s', 'bm-wp-experience' ), $agent['ip'] ),
			/* translators: 1. HTTP method and path */
			sprintf( __( 'Request: %s', 'bm-wp-experience' ), $agent['method'] . ' ' . $agent['url'] ),
			/* translators: 1. User agent of the visitor */
			sprintf( __( 'User agent: %s', 'bm-wp-experience' ), $agent['user_agent'] ),
			/* translators: 1. Site URL */
			sprintf( __( 'Website: %s', 'bm-wp-experience' ), home_url() ),
			/* translators: 1. Date and time */
			sprintf( __( 'Time: %s', 'bm-wp-experience' ), wp_date( 'Y-m-d H:i:s T' ) ),
			'',
			__( 'The IP address is not blocked.', 'bm-wp-experience' ),
		];

		wp_mail(
			array_map( 'trim', explode( ',', BM_WP_TARPIT_MAIL_TO ) ),
			/* translators: 1. Site Name */
			sprintf( __( '[%s] The tarpit caught a probable AI agent', 'bm-wp-experience' ), wp_specialchars_decode( get_option( 'blogname' ), ENT_QUOTES ) ),
			implode( "\n", $message )
		);
	}

	/**
	 * Waits only if a slot is free. Without this limit, an agent can keep all
	 * the PHP workers busy and stop the site.
	 *
	 * The slots are database locks. The database releases them when the
	 * connection closes, so a stopped worker cannot keep one.
	 */
	protected static function delay( int $seconds ): void {
		global $wpdb;

		for ( $slot = 0; $slot < self::MAX_CONCURRENT_WAITS; $slot++ ) {
			// All the sites on a database server share the lock names.
			$lock = bin2hex( self::secret( "delay-{$slot}" ) );

			if ( '1' === $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 0)', $lock ) ) ) {
				sleep( $seconds );
				$wpdb->query( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock ) );

				return;
			}
		}
	}
}
