<?php
/**
 * The passkey button on the login screens.
 *
 * @var string $login_url
 * @var bool   $primary
 */

use Bernskiold\WP\Experience\Modules\Security\Passkeys;

?>
<div class="passkey-login" data-bmwp-passkey-login data-ajax-url="<?php echo esc_url( admin_url( 'admin-ajax.php' ) ); ?>" data-login-url="<?php echo esc_url( $login_url ); ?>" hidden>
	<input type="hidden" name="<?php echo esc_attr( Passkeys::FIELD ); ?>" value="" />
	<button type="button" class="button button-large<?php echo $primary ? ' button-primary' : ''; ?>"><?php esc_html_e( 'Log in with a passkey', 'bm-wp-experience' ); ?></button>
	<p class="passkey-login-error" role="alert" data-passkey-error="failed" hidden><?php esc_html_e( 'The passkey did not work. Please try again.', 'bm-wp-experience' ); ?></p>
</div>
