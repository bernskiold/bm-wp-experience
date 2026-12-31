<?php
/**
 * Passkeys on the profile screen.
 *
 * @var int                  $user_id
 * @var array<string, array> $passkeys
 * @var bool                 $can_add
 */

use Bernskiold\WP\Experience\Modules\Security\Passkeys;
use Bernskiold\WP\Experience\Modules\Security\TwoFactorAuthentication;

?>
<div
	class="passkeys-section"
	data-bmwp-passkeys
	data-ajax-url="<?php echo esc_url( admin_url( 'admin-ajax.php' ) ); ?>"
	data-user-id="<?php echo esc_attr( (string) $user_id ); ?>"
	data-nonce="<?php echo esc_attr( wp_create_nonce( TwoFactorAuthentication::nonce_action( 'passkey', $user_id ) ) ); ?>"
	data-confirm-remove="<?php esc_attr_e( 'Remove this passkey? It can then no longer be used to log in.', 'bm-wp-experience' ); ?>"
>
	<h2><?php esc_html_e( 'Passkeys', 'bm-wp-experience' ); ?></h2>
	<p><?php esc_html_e( 'Log in with your fingerprint, face or device PIN instead of your password and two-factor code.', 'bm-wp-experience' ); ?></p>
	<p><?php esc_html_e( 'With a passkey, your password alone is no longer enough to log in.', 'bm-wp-experience' ); ?></p>

	<div class="notice notice-error inline" role="alert" data-passkey-error="failed" hidden>
		<p><?php esc_html_e( 'That did not work. Reload the page and try again.', 'bm-wp-experience' ); ?></p>
	</div>
	<div class="notice notice-error inline" role="alert" data-passkey-error="exists" hidden>
		<p><?php esc_html_e( 'This device already has a passkey for your account.', 'bm-wp-experience' ); ?></p>
	</div>

	<div class="passkeys-codes" data-passkey-codes hidden>
		<p><?php esc_html_e( 'Save these backup codes in a safe place. If you lose your passkey, you need one of them to log in. You will not see them again.', 'bm-wp-experience' ); ?></p>
		<p class="two-factor-recovery-codes" data-passkey-codes-list></p>
		<button type="button" class="button button-primary" data-passkey-done><?php esc_html_e( 'I Have Saved the Codes', 'bm-wp-experience' ); ?></button>
	</div>

	<table class="form-table" role="presentation" data-passkey-setup>
		<?php if ( $passkeys ) : ?>
			<tr>
				<th scope="row"><?php esc_html_e( 'Saved Passkeys', 'bm-wp-experience' ); ?></th>
				<td>
					<table class="widefat striped passkeys-list">
						<thead>
							<tr>
								<th scope="col"><?php esc_html_e( 'Name', 'bm-wp-experience' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Added', 'bm-wp-experience' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Last used', 'bm-wp-experience' ); ?></th>
								<th scope="col"><span class="screen-reader-text"><?php esc_html_e( 'Actions', 'bm-wp-experience' ); ?></span></th>
							</tr>
						</thead>
						<tbody>
							<?php foreach ( $passkeys as $key => $passkey ) : ?>
								<tr>
									<td>
										<?php echo esc_html( $passkey['name'] ); ?>
										<?php if ( Passkeys::get_rp_id() !== $passkey['domain'] ) : ?>
											<br><span class="description">
												<?php
												/* translators: 1. Domain name */
												echo esc_html( sprintf( __( 'Only works on %s', 'bm-wp-experience' ), $passkey['domain'] ) );
												?>
											</span>
										<?php endif; ?>
									</td>
									<td><?php echo esc_html( (string) wp_date( get_option( 'date_format' ), $passkey['created'] ) ); ?></td>
									<td><?php echo $passkey['last_used'] ? esc_html( (string) wp_date( get_option( 'date_format' ), $passkey['last_used'] ) ) : esc_html__( 'Never', 'bm-wp-experience' ); ?></td>
									<td>
										<button type="button" class="button button-small" data-passkey-remove="<?php echo esc_attr( $key ); ?>" aria-label="<?php echo esc_attr( sprintf( /* translators: 1. Name of the passkey */ __( 'Remove %s', 'bm-wp-experience' ), $passkey['name'] ) ); ?>"><?php esc_html_e( 'Remove', 'bm-wp-experience' ); ?></button>
									</td>
								</tr>
							<?php endforeach; ?>
						</tbody>
					</table>
				</td>
			</tr>
		<?php endif; ?>
		<?php if ( $can_add ) : ?>
			<tbody data-passkey-supported hidden>
				<tr>
					<th scope="row"><label for="bmwp-passkey-name"><?php esc_html_e( 'New Passkey Name', 'bm-wp-experience' ); ?></label></th>
					<td>
						<input type="text" id="bmwp-passkey-name" class="regular-text" maxlength="100" placeholder="<?php esc_attr_e( 'For example: Work laptop', 'bm-wp-experience' ); ?>" data-passkey-name />
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="bmwp-passkey-password"><?php esc_html_e( 'Current Password', 'bm-wp-experience' ); ?></label></th>
					<td>
						<?php // Without a name, so that saving the profile does not send it. ?>
						<input type="password" id="bmwp-passkey-password" class="regular-text" autocomplete="current-password" aria-describedby="bmwp-passkey-password-error" data-passkey-password />
						<button type="button" class="button" data-passkey-add><?php esc_html_e( 'Add Passkey', 'bm-wp-experience' ); ?></button>
						<p id="bmwp-passkey-password-error" class="passkeys-password-error" role="alert" data-passkey-password-error hidden></p>
					</td>
				</tr>
			</tbody>
		<?php endif; ?>
	</table>
</div>
