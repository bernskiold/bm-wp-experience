<?php

namespace Bernskiold\WP\Experience\Modules;

use Bernskiold\WP\Experience\Plugin;
use DateTimeImmutable;
use WP_Application_Passwords;
use WP_User;

/**
 * Access Review
 *
 * E-mails a list of everyone with admin panel access to the configured
 * recipients on the first day of each quarter.
 */
class Access_Review extends Module {

	public const ENABLED_OPTION    = 'bm_wp_access_review_enabled';
	public const RECIPIENTS_OPTION = 'bm_wp_access_review_recipients';
	public const CRON_HOOK         = 'bm_wpexp_send_access_review';

	/**
	 * User meta with the time of the last sign-in. WordPress does not keep it.
	 */
	public const LAST_LOGIN_META_KEY = 'bm_wpexp_last_login';

	/**
	 * When this site started to record sign-ins.
	 */
	public const RECORDING_SINCE_OPTION = 'bm_wpexp_last_login_since';

	public static function hooks(): void {
		add_action( 'admin_init', [ self::class, 'register_settings' ] );
		add_action( 'init', [ self::class, 'sync_schedule' ] );
		add_action( self::CRON_HOOK, [ self::class, 'send' ] );

		// Also while the review is off, so that the first one is useful.
		// Two-factor stops the request at priority 2 and 3, so wp_login only
		// gets here for sign-ins that are complete.
		add_action( 'init', [ self::class, 'start_recording' ] );
		add_action( 'wp_login', static fn( string $username, WP_User $user ) => self::record_login( $user->ID ), 10, 2 );
		add_action( 'bm_wpexp_two_factor_login', [ self::class, 'record_login' ] );
	}

	public static function register_settings(): void {
		register_setting( 'general', self::ENABLED_OPTION, [
			'type'              => 'boolean',
			'sanitize_callback' => 'rest_sanitize_boolean',
		] );

		register_setting( 'general', self::RECIPIENTS_OPTION, [
			'type'              => 'string',
			'sanitize_callback' => [ self::class, 'sanitize_recipients' ],
		] );

		add_settings_section( 'bm-access-review', __( 'Access Review', 'bm-wp-experience' ), '__return_null', 'general' );

		add_settings_field( self::ENABLED_OPTION, __( 'Quarterly access review', 'bm-wp-experience' ), [ self::class, 'render_enabled_field' ], 'general', 'bm-access-review' );

		add_settings_field( self::RECIPIENTS_OPTION, __( 'Recipients', 'bm-wp-experience' ), [ self::class, 'render_recipients_field' ], 'general', 'bm-access-review', [
			'label_for' => self::RECIPIENTS_OPTION,
		] );
	}

	public static function render_enabled_field(): void {
		$next = wp_next_scheduled( self::CRON_HOOK );
		?>
		<label for="<?php echo esc_attr( self::ENABLED_OPTION ); ?>">
			<input type="checkbox" id="<?php echo esc_attr( self::ENABLED_OPTION ); ?>" name="<?php echo esc_attr( self::ENABLED_OPTION ); ?>" value="1" <?php checked( get_option( self::ENABLED_OPTION ) ); ?>>
			<?php esc_html_e( 'E-mail a list of users with admin panel access every quarter', 'bm-wp-experience' ); ?>
		</label>
		<?php if ( 'production' !== wp_get_environment_type() ) : ?>
			<p class="description"><?php esc_html_e( 'Only sent from production environments.', 'bm-wp-experience' ); ?></p>
		<?php elseif ( $next ) : ?>
			<p class="description">
				<?php
				/* translators: 1. Date */
				echo esc_html( sprintf( __( 'Next review: %s', 'bm-wp-experience' ), wp_date( get_option( 'date_format' ), $next ) ) );
				?>
			</p>
		<?php endif;
	}

	public static function render_recipients_field(): void {
		?>
		<input type="text" class="regular-text" id="<?php echo esc_attr( self::RECIPIENTS_OPTION ); ?>" name="<?php echo esc_attr( self::RECIPIENTS_OPTION ); ?>" value="<?php echo esc_attr( get_option( self::RECIPIENTS_OPTION, '' ) ); ?>">
		<p class="description"><?php esc_html_e( 'Separate e-mail addresses with commas.', 'bm-wp-experience' ); ?></p>
		<?php
	}

	/**
	 * Keep the valid addresses, and tell the user about the ones we dropped.
	 *
	 * @param mixed $value
	 */
	public static function sanitize_recipients( $value ): string {
		$addresses = array_unique( array_filter( array_map( 'trim', explode( ',', (string) $value ) ) ) );
		$valid     = array_filter( $addresses, 'is_email' );
		$invalid   = array_diff( $addresses, $valid );

		if ( $invalid ) {
			add_settings_error( self::RECIPIENTS_OPTION, 'invalid_recipients', sprintf(
				/* translators: 1. Comma-separated list of e-mail addresses */
				__( 'These access review recipients are not valid e-mail addresses and were removed: %s', 'bm-wp-experience' ),
				esc_html( implode( ', ', $invalid ) )
			) );
		}

		return implode( ', ', $valid );
	}

	/**
	 * Keep the scheduled event in line with the settings.
	 *
	 * The event runs once, and the first request after it schedules the next
	 * one, because WP-Cron intervals can't follow calendar quarters.
	 */
	public static function sync_schedule(): void {
		$is_scheduled = (bool) wp_next_scheduled( self::CRON_HOOK );

		if ( self::is_enabled() === $is_scheduled ) {
			return;
		}

		if ( $is_scheduled ) {
			wp_clear_scheduled_hook( self::CRON_HOOK );
		} else {
			wp_schedule_single_event( self::get_next_quarter_start( current_datetime() )->getTimestamp(), self::CRON_HOOK );
		}
	}

	/**
	 * 08:00 on the first day of the quarter after the given date.
	 */
	public static function get_next_quarter_start( DateTimeImmutable $date ): DateTimeImmutable {
		$quarter = (int) ceil( (int) $date->format( 'n' ) / 3 );

		// Month 13 rolls over to January of the next year.
		return $date->setDate( (int) $date->format( 'Y' ), $quarter * 3 + 1, 1 )->setTime( 8, 0 );
	}

	public static function start_recording(): void {
		if ( ! get_option( self::RECORDING_SINCE_OPTION ) ) {
			update_option( self::RECORDING_SINCE_OPTION, time() );
		}
	}

	public static function record_login( int $user_id ): void {
		update_user_meta( $user_id, self::LAST_LOGIN_META_KEY, time() );
	}

	/**
	 * The date of the last sign-in, or since when there has been none.
	 */
	public static function describe_last_login( WP_User $user ): string {
		$format     = get_option( 'date_format' );
		$last_login = (int) get_user_meta( $user->ID, self::LAST_LOGIN_META_KEY, true );

		if ( $last_login ) {
			return (string) wp_date( $format, $last_login );
		}

		// A newer account cannot have signed in before it existed.
		$since = max( (int) get_option( self::RECORDING_SINCE_OPTION ), (int) strtotime( $user->user_registered . ' UTC' ) );

		/* translators: 1. Date */
		return sprintf( __( 'none since %s', 'bm-wp-experience' ), wp_date( $format, $since ) );
	}

	/**
	 * @return string[] One line for each application password of the user.
	 */
	public static function describe_application_passwords( WP_User $user ): array {
		return array_map( static function ( array $item ) {
			if ( empty( $item['last_used'] ) ) {
				/* translators: 1. Name of the application password */
				return sprintf( __( '%s, never used', 'bm-wp-experience' ), $item['name'] );
			}

			/* translators: 1. Name of the application password, 2. Date */
			return sprintf( __( '%1$s, last used %2$s', 'bm-wp-experience' ), $item['name'], wp_date( get_option( 'date_format' ), $item['last_used'] ) );
		}, WP_Application_Passwords::get_user_application_passwords( $user->ID ) );
	}

	public static function send(): void {
		if ( ! self::is_enabled() ) {
			return;
		}

		$site_name = wp_specialchars_decode( get_option( 'blogname' ), ENT_QUOTES );
		$groups    = self::get_users_by_role();

		ob_start();
		include Plugin::get_view_path( 'emails/access-review' );
		$message = ob_get_clean();

		// Postal reads the content type from this filter, not from the headers.
		$content_type = static fn () => 'text/html';
		add_filter( 'wp_mail_content_type', $content_type );

		/* translators: 1. Site Name */
		wp_mail( self::get_recipients(), sprintf( __( '[%s] Quarterly access review', 'bm-wp-experience' ), $site_name ), $message );

		remove_filter( 'wp_mail_content_type', $content_type );
	}

	/**
	 * Users with admin panel access, grouped by what gives them that access.
	 * A user with several roles is in several groups.
	 *
	 * @return array<string, WP_User[]> Users keyed by group label.
	 */
	public static function get_users_by_role(): array {
		global $wpdb;

		$roles          = wp_roles();
		$ignored_roles  = self::get_roles_without_access();
		$ignored_values = [ serialize( [] ) ];

		foreach ( $ignored_roles as $role ) {
			$ignored_values[] = serialize( [ $role => true ] );
		}

		// Shops can have many thousands of customers, so leave out everyone who
		// only has a role without access in the query.
		$users = get_users( [
			'meta_key'     => $wpdb->get_blog_prefix() . 'capabilities',
			'meta_value'   => $ignored_values,
			'meta_compare' => 'NOT IN',
			'orderby'      => 'display_name',
		] );

		$groups = array_fill_keys( array_keys( $roles->role_names ), [] );
		$custom = [];

		foreach ( $users as $user ) {
			// Holds the user's roles and any capabilities granted to them directly.
			$granted = array_diff( array_keys( array_filter( $user->caps ) ), $ignored_roles, [ 'read', 'level_0' ] );

			foreach ( array_intersect( $granted, array_keys( $groups ) ) as $role ) {
				$groups[ $role ][] = $user;
			}

			if ( array_diff( $granted, array_keys( $groups ) ) ) {
				$custom[] = $user;
			}
		}

		$labelled = [];

		// Super admins can access every site without being a user on it.
		if ( is_multisite() && get_super_admins() ) {
			$labelled[ __( 'Super Admin', 'bm-wp-experience' ) ] = get_users( [
				'blog_id'   => 0,
				'login__in' => get_super_admins(),
				'orderby'   => 'display_name',
			] );
		}

		foreach ( $groups as $role => $role_users ) {
			$labelled[ translate_user_role( $roles->role_names[ $role ] ) ] = $role_users;
		}

		$labelled[ __( 'Individually granted permissions', 'bm-wp-experience' ) ] = $custom;

		return array_filter( $labelled );
	}

	/**
	 * Roles that can do nothing in the admin panel except edit their own
	 * profile, such as subscribers and WooCommerce customers.
	 *
	 * @return string[]
	 */
	protected static function get_roles_without_access(): array {
		$roles = array_filter( wp_roles()->roles, static fn ( $role ) => ! array_diff( array_keys( array_filter( $role['capabilities'] ) ), [ 'read', 'level_0' ] ) );

		return apply_filters( 'bm_wpexp_access_review_roles_without_access', array_keys( $roles ) );
	}

	/**
	 * @return string[]
	 */
	protected static function get_recipients(): array {
		return array_filter( array_map( 'trim', explode( ',', (string) get_option( self::RECIPIENTS_OPTION, '' ) ) ) );
	}

	/**
	 * Staging sites are often copies of production, settings included, so only
	 * production sends the review.
	 */
	protected static function is_enabled(): bool {
		return 'production' === wp_get_environment_type() && get_option( self::ENABLED_OPTION ) && self::get_recipients();
	}
}
