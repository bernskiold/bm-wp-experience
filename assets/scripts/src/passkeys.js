/**
 * Passkeys.
 *
 * Drives the buttons rendered by `views/public/passkey-login.php` (login
 * screen), `views/admin/passkeys.php` (user profile) and
 * `views/public/2fa-activation.php` (forced setup on the login screen).
 *
 * Markup contract:
 * - Roots: `[data-bmwp-passkey-login]` inside the form to submit, and
 *   `[data-bmwp-passkeys]` to add passkeys. Both have `data-ajax-url`. The
 *   login root can have `data-login-url` to submit the form there instead. The
 *   other has `data-nonce`, and `data-user-id` (profile) or `data-session`
 *   (forced setup).
 * - The login root and `[data-passkey-supported]` are hidden until we know
 *   that the browser has passkeys. `[data-passkey-unsupported]` is the reverse.
 * - `[data-passkey-codes]` replaces `[data-passkey-setup]` when there are
 *   backup codes to save.
 * - `[data-passkey-error="failed"|"exists"]` messages.
 * - `[data-passkey-password]` (profile) is needed to add a passkey. The server
 *   writes the message for `[data-passkey-password-error]`.
 */

/**
 * Internal dependencies
 */
import { post } from './post';

export function decode( value ) {
	const binary = window.atob(
		value.replace( /-/g, '+' ).replace( /_/g, '/' )
	);

	return Uint8Array.from( binary, ( char ) => char.charCodeAt( 0 ) );
}

export function encode( buffer ) {
	const binary = Array.from( new Uint8Array( buffer ), ( byte ) =>
		String.fromCharCode( byte )
	).join( '' );

	return window
		.btoa( binary )
		.replace( /\+/g, '-' )
		.replace( /\//g, '_' )
		.replace( /=+$/, '' );
}

/**
 * Get the options for the browser from the server.
 *
 * @param {string} url    The admin-ajax.php URL.
 * @param {Object} fields Form fields to send.
 * @return {Promise<Object>} The options, with binary values decoded.
 */
async function getOptions( url, fields ) {
	const { success, data } = await post( url, fields );

	if ( ! success ) {
		throw Object.assign( new Error( 'The server refused the request.' ), {
			passwordError: data?.password_error,
		} );
	}

	const options = { ...data, challenge: decode( data.challenge ) };

	if ( data.user ) {
		options.user = { ...data.user, id: decode( data.user.id ) };
	}

	if ( data.excludeCredentials ) {
		options.excludeCredentials = data.excludeCredentials.map(
			( credential ) => ( { ...credential, id: decode( credential.id ) } )
		);
	}

	return options;
}

/**
 * Run a passkey action. The button is disabled and old errors are hidden
 * while it runs.
 *
 * @param {HTMLElement}       root   The root element.
 * @param {HTMLButtonElement} button The button that was clicked.
 * @param {() => Promise}     action What to do.
 */
async function run( root, button, action ) {
	const passwordError = root.querySelector( '[data-passkey-password-error]' );
	const showError = ( name ) =>
		root.querySelectorAll( '[data-passkey-error]' ).forEach( ( error ) => {
			error.hidden = error.dataset.passkeyError !== name;
		} );

	showError( null );
	button.disabled = true;

	if ( passwordError ) {
		passwordError.hidden = true;
	}

	try {
		await action();
	} catch ( error ) {
		if ( error.passwordError && passwordError ) {
			passwordError.textContent = error.passwordError;
			passwordError.hidden = false;
			root.querySelector( '[data-passkey-password]' ).focus();
			// The browser also reports this when the user closes its dialog.
		} else if ( error.name !== 'NotAllowedError' ) {
			showError(
				error.name === 'InvalidStateError' ? 'exists' : 'failed'
			);
		}
	}

	button.disabled = false;
}

const isSupported = () =>
	Boolean( window.PublicKeyCredential && window.navigator.credentials );

export function initLogin( root ) {
	const form = root.closest( 'form' );

	if ( ! isSupported() ) {
		const message = form.querySelector( '[data-passkey-unsupported]' );

		if ( message ) {
			message.hidden = false;
		}

		return;
	}

	const button = root.querySelector( 'button' );

	// WordPress has no hook after its own button.
	form.append( root );
	root.hidden = false;

	button.addEventListener( 'click', () =>
		run( root, button, async () => {
			const publicKey = await getOptions( root.dataset.ajaxUrl, {
				action: 'bmwp_passkey_login_options',
			} );
			const { rawId, response } = await window.navigator.credentials.get(
				{ publicKey }
			);

			root.querySelector( 'input' ).value = JSON.stringify( {
				id: encode( rawId ),
				clientDataJSON: encode( response.clientDataJSON ),
				authenticatorData: encode( response.authenticatorData ),
				signature: encode( response.signature ),
				userHandle: encode( response.userHandle ),
			} );

			// A half-typed password would make this a password sign-in.
			const password = form.querySelector( '[name="pwd"]' );

			if ( password ) {
				password.value = '';
			}

			// The form for the two-factor code posts somewhere else.
			if ( root.dataset.loginUrl ) {
				form.setAttribute( 'action', root.dataset.loginUrl );
			}

			// WordPress names its button "submit", which hides form.submit().
			window.HTMLFormElement.prototype.submit.call( form );
		} )
	);
}

export function initSetup( root ) {
	const { ajaxUrl, userId, session, nonce } = root.dataset;
	const addButton = root.querySelector( '[data-passkey-add]' );
	const subject = userId
		? { user_id: userId, nonce }
		: { bmwp_2fa_session: session, nonce };

	const save = async ( fields ) => {
		const { success, data } = await post( ajaxUrl, {
			...fields,
			...subject,
		} );

		if ( ! success ) {
			throw new Error( 'The server refused the request.' );
		}

		if ( ! data?.recovery_codes?.length ) {
			window.location.reload();
			return;
		}

		root.querySelector( '[data-passkey-codes-list]' ).textContent =
			data.recovery_codes.join( ' ' );
		root.querySelector( '[data-passkey-setup]' ).hidden = true;
		root.querySelector( '[data-passkey-codes]' ).hidden = false;
	};

	root.querySelector( '[data-passkey-done]' ).addEventListener( 'click', () =>
		window.location.reload()
	);

	root.querySelectorAll( '[data-passkey-remove]' ).forEach( ( button ) => {
		button.addEventListener( 'click', () => {
			// eslint-disable-next-line no-alert
			if ( window.confirm( root.dataset.confirmRemove ) ) {
				run( root, button, () =>
					save( {
						action: 'bmwp_passkey_delete',
						passkey: button.dataset.passkeyRemove,
					} )
				);
			}
		} );
	} );

	if ( ! addButton || ! isSupported() ) {
		return;
	}

	const nameInput = root.querySelector( '[data-passkey-name]' );
	const passwordInput = root.querySelector( '[data-passkey-password]' );

	root.querySelector( '[data-passkey-supported]' ).hidden = false;

	addButton.addEventListener( 'click', () =>
		run( root, addButton, async () => {
			const publicKey = await getOptions( ajaxUrl, {
				action: 'bmwp_passkey_register_options',
				password: passwordInput?.value ?? '',
				...subject,
			} );
			const { response } = await window.navigator.credentials.create( {
				publicKey,
			} );

			await save( {
				action: 'bmwp_passkey_register',
				name: nameInput?.value ?? '',
				credential: JSON.stringify( {
					clientDataJSON: encode( response.clientDataJSON ),
					attestationObject: encode( response.attestationObject ),
				} ),
			} );
		} )
	);

	// Enter would otherwise save the whole profile.
	[ nameInput, passwordInput ].forEach( ( input ) =>
		input?.addEventListener( 'keydown', ( event ) => {
			if ( event.key === 'Enter' ) {
				event.preventDefault();
				addButton.click();
			}
		} )
	);
}

export function initAll() {
	document
		.querySelectorAll( '[data-bmwp-passkey-login]' )
		.forEach( initLogin );
	document.querySelectorAll( '[data-bmwp-passkeys]' ).forEach( initSetup );
}

if ( document.readyState === 'loading' ) {
	document.addEventListener( 'DOMContentLoaded', initAll );
} else {
	initAll();
}
