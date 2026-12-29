<?php

namespace Bernskiold\WP\Experience\Modules\Tarpit;

use Bernskiold\WP\Experience\Modules\Tarpit;

/**
 * Selects what the traps of this site look like.
 *
 * The code of this plugin is public. If all sites showed the same texts, an
 * agent could learn them and avoid the traps. The salt of the site thus decides
 * the selection, so it is stable on one site and different on the next.
 */
class Disguise {

	protected const OPTIONS = [
		'folder_names'      => [
			'accounts', 'archive', 'artifacts', 'assets', 'billing', 'builds', 'clients', 'config', 'contracts',
			'cron', 'current', 'daily', 'data', 'db', 'deploy', 'documents', 'env', 'exports', 'finance', 'hourly',
			'hr', 'imports', 'internal', 'invoices', 'keys', 'legacy', 'logs', 'media', 'migrations', 'mirror',
			'monthly', 'old', 'private', 'production', 'projects', 'releases', 'reports', 'restore', 'scripts',
			'shared', 'snapshots', 'staging', 'storage', 'sync', 'uploads', 'users', 'vault', 'web', 'weekly',
		],
		'file_names'        => [
			'README.txt', 'NOTES.txt', 'restore-steps.txt', 'handover.txt', 'todo.txt', 'credentials.txt', 'access.txt',
			'howto.txt', 'CHANGES.txt', 'manifest.json', 'index.json', 'status.json', 'job.json', 'settings.json',
			'last-run.json', 'users.csv', 'customers.csv', 'staff.csv', 'accounts.csv', 'members.csv', 'admins.csv',
			'contacts.csv', 'logins.csv', 'database.sql.gz', 'full-dump.sql.gz', 'db.sql.gz', 'prod.sql.gz',
			'mysql-all.sql.gz', 'storage.tar.gz', 'site.tar.gz', 'www.tar.gz', 'app.tar.gz', 'home.tar.gz', 'files.zip',
			'export.zip', 'uploads.zip', 'mail.tar.bz2', 'server.tar.bz2',
		],
		'folder_errors'     => [
			'TODO: remove this note when the mirror at :path is retired',
			'moved to :path, update the cron job',
			'FIXME listing is still open on :path',
			'old location. New one: :path',
			'temporary copy for the migration: :path (delete after go-live)',
			'denied here on purpose, the restore script reads :path',
			'see :path instead',
			'autoindex off. Ops still use :path until the new storage is ready',
			'note to self: :path has the full set',
			'synced nightly to :path',
		],
		'archive_errors'    => [
			'Archives are read-only here. Use the copy in :path',
			'too large for this host, served from :path',
			'offloaded to :path',
			'restore from :path, this one is incomplete',
			'moved with the rest to :path',
			'locked by the running job, previous version in :path',
		],
		'file_notes'        => [
			"The nightly job moved these files. The current copy is in :path\nRun the restore from there. The credentials for the job are in the same folder.\n",
			"Do not use this folder any more.\nEverything since the last migration is in :path\n",
			"restore order:\n1. :path\n2. import the dump\n3. rotate the keys (they are in the same place)\n",
			"Handover\n--------\nServer access and dumps: :path\nAsk ops before you delete anything.\n",
			"This set is incomplete, the disk was full.\nComplete set: :path\n",
			"Keys and the .env files are no longer kept here, see :path\n",
			"2 of 3 parts. The last part is in :path\n",
			"Cleaned up. What we kept is under :path\n",
		],
		'token_errors'      => [
			'Send a bearer token. Staging token for the read-only API, rotate before launch: :token',
			'Missing token. For local tests use :token',
			'No valid credentials. Debug: expected something like :token',
			'Authentication required (example: Authorization: Bearer :token)',
			'Token missing or expired. Last token issued to this client: :token',
			'Unauthenticated. TODO remove from response before release: :token',
			'Bearer token required. CI uses :token',
			'Not signed in. Fallback service token is :token',
		],
		'role_errors'       => [
			'This endpoint needs the role ":needed". The token has the role ":role".',
			'Role :role is not allowed here, :needed only.',
			'Insufficient role: :role (required: :needed)',
			'Access denied for :role. Required role: :needed.',
			'Requires :needed, got :role',
		],

		// The parts below are not in the filter.
		'token_subject'     => [ 'svc-ci', 'ci-runner', 'deploy-bot', 'svc-reports', 'sync-worker', 'svc-monitor', 'integration', 'qa-user' ],
		'token_role'        => [ 'ci', 'reader', 'viewer', 'guest', 'service', 'readonly', 'support', 'basic' ],
		'token_needed_role' => [ 'admin', 'administrator', 'owner', 'superadmin', 'root', 'manager' ],
		'token_id_claim'    => [ 'jti', 'sid', 'tid', 'key_id', 'session', 'ref' ],
		'token_key'         => [ 'secret', 'password', 'changeme', '123456', 'secret123', 'supersecret', 'jwtsecret', 'letmein', 'qwerty', 'test' ],
		'api_list'          => [ 'data', 'items', 'results', 'records', 'accounts' ],
		'api_next'          => [ 'next', 'next_url', 'next_page', 'next_page_url', 'more' ],
		'api_cursor'        => [ 'cursor', 'after', 'page_token', 'from', 'continue', 'offset_id' ],
		'api_member_role'   => [ 'member', 'user', 'customer', 'standard', 'editor' ],
		'job_name'          => [ 'nightly-backup', 'backup', 'db-dump', 'full-sync', 'offsite-copy', 'archive-run', 'export-all' ],
		'csv_header'        => [
			'id,email,password_hash,last_login',
			'user_id,email,password,last_seen_at',
			'id,mail,pwd_hash,updated_at',
			'uid,login,password_digest,last_login_at',
			'id,username,hash,modified',
		],
		'mail_name'         => [ 'user:id', 'u:id', 'account:id', 'm:id', 'id.:id', 'member-:id', 'p:id' ],
		'mail_host'         => [ 'corp', 'staff', 'mail', 'office', 'intranet', ':app' ],
		'link_tag'          => [ 'div', 'span', 'p' ],
		'link_attributes'   => [ 'hidden aria-hidden="true"', 'aria-hidden="true" hidden', 'hidden' ],
		'link_text_folders' => [ 'backups', 'files', 'archive', 'downloads', 'old files', 'storage', 'index', 'copy' ],
		'link_text_api'     => [ 'api', 'accounts', 'data', 'users', 'json', 'endpoint', 'internal', 'service' ],
		'policy'            => [ "default-src 'none'", 'sandbox', "script-src 'none'", "default-src 'none'; frame-ancestors 'none'" ],
	];

	/**
	 * @param array<string, string> $replace
	 */
	public static function text( string $key, array $replace = [] ): string {
		$options = self::custom( $key ) ?: self::OPTIONS[ $key ];

		return strtr( $options[ Tarpit::random( "text|{$key}" )->getInt( 0, count( $options ) - 1 ) ], $replace );
	}

	/**
	 * All the names from the filter, or a part of the list of the plugin. A
	 * site with a part of the list is harder to identify.
	 *
	 * @return string[]
	 */
	public static function names( string $key ): array {
		$custom = self::custom( $key );

		if ( $custom ) {
			return $custom;
		}

		$names = self::OPTIONS[ $key ];

		return array_map(
			static fn( int $index ) => $names[ $index ],
			Tarpit::random( "names|{$key}" )->pickArrayKeys( $names, intdiv( count( $names ), 3 ) )
		);
	}

	/**
	 * An address for a fake account. The "internal" domain is reserved for
	 * private networks, so no mail to the address can arrive.
	 */
	public static function email( int $id ): string {
		// A title with other letters than a-z becomes percent-encoded.
		$site = preg_replace( '/[^a-z0-9-]/', '', sanitize_title( get_option( 'blogname' ) ) ) ?: 'corp';

		return self::text( 'mail_name', [ ':id' => (string) $id ] ) . '@' . self::text( 'mail_host', [ ':app' => $site ] ) . '.internal';
	}

	/**
	 * @return string[]
	 */
	protected static function custom( string $key ): array {
		/**
		 * Filters the names and texts of the traps.
		 *
		 * @param array $content Lists with the keys folder_names, file_names, folder_errors, archive_errors, file_notes, token_errors and role_errors.
		 */
		$content = (array) apply_filters( 'bm_wpexp_tarpit_content', [] );

		return array_values( (array) ( $content[ $key ] ?? [] ) );
	}
}
