<?php

namespace Bernskiold\WP\Experience\Modules\Health_Checks\Security;

use Bernskiold\WP\Experience\Modules\Upload_Lock;

/**
 * Only Apache and LiteSpeed read the .htaccess rule, so this check opens a
 * harmless PHP file in the uploads folder to see what the server does with it.
 */
class Upload_Lock_Check extends Security_Check {

	public static string $key = 'bm_upload_lock';

	protected static function test(): array {
		$runs_php = self::can_run_php();

		if ( null === $runs_php ) {
			return [
				'status'      => 'recommended',
				'label'       => __( 'Could not check whether PHP files in the uploads folder can run.', 'bm-wp-experience' ),
				'description' => sprintf( '<p>%s</p>', __( 'The site could not create or open a test file in the uploads folder.', 'bm-wp-experience' ) ),
			];
		}

		if ( ! $runs_php ) {
			return [
				'label'       => __( 'PHP files in the uploads folder cannot run.', 'bm-wp-experience' ),
				'description' => sprintf( '<p>%s</p>', __( 'If an attacker manages to upload a PHP file, the server does not run it.', 'bm-wp-experience' ) ),
			];
		}

		$path = untrailingslashit( (string) wp_parse_url( Upload_Lock::get_uploads()['baseurl'], PHP_URL_PATH ) );

		return [
			'status'      => 'critical',
			'label'       => __( 'PHP files in the uploads folder can run.', 'bm-wp-experience' ),
			'description' => sprintf(
				'<p>%s</p><p>%s</p><pre>%s</pre>',
				__( 'An attacker who manages to upload a PHP file can take over the site. On Apache and LiteSpeed, this plugin adds a rule to the .htaccess file in the uploads folder once a day. Check that the file can be written, and that the server reads .htaccess files.', 'bm-wp-experience' ),
				__( 'On nginx, add this rule to the server configuration, above the rule that runs PHP files:', 'bm-wp-experience' ),
				esc_html( "location ~* ^{$path}/.*\\.ph(p[0-9]*|ps|tml?|ar|t)(\\.|/|$) {\n    deny all;\n}" )
			),
		];
	}

	/**
	 * @return bool|null Null if the test could not be done.
	 */
	protected static function can_run_php(): ?bool {
		$uploads = Upload_Lock::get_uploads();
		$name    = 'bm-upload-lock-' . strtolower( wp_generate_password( 20, false ) ) . '.php';
		$file    = $uploads['basedir'] . '/' . $name;

		// The word is only in one piece in the response if the file has run.
		if ( ! is_dir( $uploads['basedir'] ) || ! @file_put_contents( $file, "<?php echo 'bm-' . 'executed';" ) ) {
			return null;
		}

		$response = wp_remote_get( $uploads['baseurl'] . '/' . $name, [
			'timeout'   => 5,
			'sslverify' => apply_filters( 'https_local_ssl_verify', false ),
		] );

		unlink( $file );

		if ( str_contains( wp_remote_retrieve_body( $response ), 'bm-executed' ) ) {
			return true;
		}

		// Other answers, such as a password prompt or an error, prove nothing.
		return in_array( wp_remote_retrieve_response_code( $response ), [ 200, 403, 404 ], true ) ? false : null;
	}

	public static function get_label(): string {
		return __( 'PHP Files in the Uploads Folder', 'bm-wp-experience' );
	}
}
