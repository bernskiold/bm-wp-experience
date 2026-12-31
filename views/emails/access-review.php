<?php
/**
 * E-Mail: Quarterly access review
 *
 * @var string                   $site_name
 * @var array<string, WP_User[]> $groups
 */

use Bernskiold\WP\Experience\Modules\Access_Review;
use Bernskiold\WP\Experience\Modules\Security\Passkeys;
use Bernskiold\WP\Experience\Modules\Security\TwoFactorAuthentication;

defined( 'ABSPATH' ) || exit;

$bm_cell = 'padding: 8px 8px 8px 0; border-bottom: 1px solid #ddd; text-align: left; vertical-align: top;';
$bm_head = $bm_cell . ' font-size: 12px;';

// Changing the role does not remove access for these groups.
$bm_notes = [
	__( 'Super Admin', 'bm-wp-experience' )                      => __( 'Changing the role is not enough for these users. Remove their super admin privileges in the network admin.', 'bm-wp-experience' ),
	__( 'Individually granted permissions', 'bm-wp-experience' ) => __( 'Changing the role is not enough for these users. Remove their extra permissions too, for example with a role editor plugin.', 'bm-wp-experience' ),
];
?>
<!DOCTYPE html>
<html lang="<?php echo esc_attr( get_bloginfo( 'language' ) ); ?>">
<head>
	<meta charset="UTF-8">
	<meta name="viewport" content="width=device-width, initial-scale=1">
</head>
<body style="margin: 0; padding: 24px; font-family: -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; font-size: 15px; line-height: 1.5; color: #222;">
	<div style="max-width: 680px;">
		<h1 style="margin: 0 0 12px; font-size: 22px;"><?php esc_html_e( 'Quarterly access review', 'bm-wp-experience' ); ?></h1>
		<p>
			<?php
			/* translators: 1. Site Name, 2. Site URL */
			echo esc_html( sprintf( __( 'These users can access the admin panel of %1$s (%2$s). Please check that each of them still needs it. If someone doesn\'t, change their role to Subscriber.', 'bm-wp-experience' ), $site_name, home_url() ) );
			?>
		</p>
		<p><?php esc_html_e( 'An application password lets another system sign in as the user, without a two-factor code. Remove the ones that nobody uses.', 'bm-wp-experience' ); ?></p>

		<?php foreach ( $groups as $bm_label => $bm_users ) : ?>
			<h2 style="margin: 28px 0 4px; font-size: 17px;"><?php echo esc_html( $bm_label . ' (' . count( $bm_users ) . ')' ); ?></h2>
			<?php if ( isset( $bm_notes[ $bm_label ] ) ) : ?>
				<p style="margin: 0 0 4px; font-size: 14px;"><?php echo esc_html( $bm_notes[ $bm_label ] ); ?></p>
			<?php endif; ?>
			<table width="100%" cellpadding="0" cellspacing="0" style="width: 100%; table-layout: fixed; border-collapse: collapse; font-size: 14px; word-wrap: break-word;">
				<thead>
					<tr>
						<th scope="col" width="45%" style="<?php echo esc_attr( $bm_head ); ?>"><?php esc_html_e( 'User', 'bm-wp-experience' ); ?></th>
						<th scope="col" width="55%" style="<?php echo esc_attr( $bm_head ); ?>"><?php esc_html_e( 'Sign-in', 'bm-wp-experience' ); ?></th>
					</tr>
				</thead>
				<tbody>
					<?php foreach ( $bm_users as $bm_user ) : ?>
						<tr>
							<td style="<?php echo esc_attr( $bm_cell ); ?>">
								<strong><?php echo esc_html( $bm_user->display_name ); ?></strong><br>
								<?php echo esc_html( $bm_user->user_login ); ?><br>
								<?php echo esc_html( $bm_user->user_email ); ?>
							</td>
							<td style="<?php echo esc_attr( $bm_cell ); ?>">
								<?php esc_html_e( 'Last sign-in:', 'bm-wp-experience' ); ?> <?php echo esc_html( Access_Review::describe_last_login( $bm_user ) ); ?><br>
								<?php esc_html_e( 'Two-factor:', 'bm-wp-experience' ); ?> <?php echo TwoFactorAuthentication::has_second_step( $bm_user->ID ) ? esc_html__( 'on', 'bm-wp-experience' ) : esc_html__( 'off', 'bm-wp-experience' ); ?><br>
								<?php esc_html_e( 'Passkeys:', 'bm-wp-experience' ); ?> <?php echo esc_html( number_format_i18n( count( Passkeys::get_passkeys( $bm_user->ID ) ) ) ); ?>
								<?php foreach ( Access_Review::describe_application_passwords( $bm_user ) as $bm_password ) : ?>
									<br><?php esc_html_e( 'Application password:', 'bm-wp-experience' ); ?> <?php echo esc_html( $bm_password ); ?>
								<?php endforeach; ?>
							</td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			</table>
		<?php endforeach; ?>

		<p style="margin-top: 28px;"><a href="<?php echo esc_url( admin_url( 'users.php' ) ); ?>"><?php esc_html_e( 'Manage users', 'bm-wp-experience' ); ?></a></p>
	</div>
</body>
</html>
