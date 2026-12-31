/**
 * Unit tests for the passkeys script.
 */

/**
 * External dependencies
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

/**
 * Internal dependencies
 */
import {
	decode,
	encode,
	initLogin,
	initSetup,
} from '../../assets/scripts/src/passkeys';

const login = `
	<form>
		<div data-bmwp-passkey-login data-ajax-url="/ajax" data-login-url="/login" hidden>
			<input type="hidden" name="bmwp_passkey" />
			<button type="button">Log in with a passkey</button>
			<p data-passkey-error="failed" hidden></p>
		</div>
		<input name="pwd" value="half-typed" />
		<input type="submit" name="submit" />
	</form>`;

const profile = `
	<div data-bmwp-passkeys data-ajax-url="/ajax" data-user-id="7" data-nonce="n">
		<div data-passkey-error="failed" hidden></div>
		<div data-passkey-error="exists" hidden></div>
		<div data-passkey-codes hidden>
			<p data-passkey-codes-list></p>
			<button type="button" data-passkey-done></button>
		</div>
		<div data-passkey-setup>
			<div data-passkey-supported hidden>
				<input data-passkey-name value="Laptop" />
				<input type="password" data-passkey-password value="secret" />
				<p data-passkey-password-error hidden></p>
				<button type="button" data-passkey-add></button>
			</div>
		</div>
	</div>`;

const bytes = ( ...values ) => new Uint8Array( values ).buffer;
const flush = () => new Promise( ( resolve ) => setTimeout( resolve, 0 ) );

const respond = ( body ) =>
	window.fetch.mockResolvedValueOnce( {
		json: () => Promise.resolve( body ),
	} );

const setUp = ( markup, selector, init ) => {
	document.body.innerHTML = markup;
	const root = document.querySelector( selector );
	init( root );
	return root;
};

const failWith = ( name ) =>
	Promise.reject( Object.assign( new Error(), { name } ) );

describe( 'passkeys', () => {
	let credentials;

	beforeEach( () => {
		credentials = { get: vi.fn(), create: vi.fn() };
		window.fetch = vi.fn();
		window.PublicKeyCredential = class {};
		Object.defineProperty( window.navigator, 'credentials', {
			value: credentials,
			configurable: true,
		} );
	} );

	afterEach( () => {
		delete window.PublicKeyCredential;
	} );

	it( 'encodes binary values as unpadded base64url', () => {
		expect( encode( bytes( 251, 255, 254, 1 ) ) ).toBe( '-__-AQ' );
		expect( Array.from( decode( '-__-AQ' ) ) ).toEqual( [
			251, 255, 254, 1,
		] );
	} );

	it( 'keeps the login button hidden in browsers without passkeys', () => {
		delete window.PublicKeyCredential;
		const root = setUp( login, '[data-bmwp-passkey-login]', initLogin );

		expect( root.hidden ).toBe( true );
	} );

	it( 'submits the answer without the half-typed password', async () => {
		const root = setUp( login, '[data-bmwp-passkey-login]', initLogin );
		const form = root.closest( 'form' );
		const submit = vi
			.spyOn( window.HTMLFormElement.prototype, 'submit' )
			.mockImplementation( () => {} );
		respond( { success: true, data: { challenge: 'AQI' } } );
		credentials.get.mockResolvedValue( {
			rawId: bytes( 1 ),
			response: {
				clientDataJSON: bytes( 2 ),
				authenticatorData: bytes( 3 ),
				signature: bytes( 4 ),
				userHandle: bytes( 5 ),
			},
		} );

		root.querySelector( 'button' ).click();
		await flush();

		const { publicKey } = credentials.get.mock.calls[ 0 ][ 0 ];
		expect( Array.from( publicKey.challenge ) ).toEqual( [ 1, 2 ] );
		expect( JSON.parse( form.elements.bmwp_passkey.value ) ).toEqual( {
			id: 'AQ',
			clientDataJSON: 'Ag',
			authenticatorData: 'Aw',
			signature: 'BA',
			userHandle: 'BQ',
		} );
		expect( form.elements.pwd.value ).toBe( '' );
		expect( form.getAttribute( 'action' ) ).toBe( '/login' );
		expect( submit ).toHaveBeenCalledOnce();
	} );

	it( 'says nothing when the user closes the dialog', async () => {
		const root = setUp( login, '[data-bmwp-passkey-login]', initLogin );
		respond( { success: true, data: { challenge: 'AQI' } } );
		credentials.get.mockReturnValue( failWith( 'NotAllowedError' ) );

		root.querySelector( 'button' ).click();
		await flush();

		expect( root.querySelector( '[data-passkey-error]' ).hidden ).toBe(
			true
		);
		expect( root.querySelector( 'button' ).disabled ).toBe( false );
	} );

	it( 'shows the backup codes after the first passkey', async () => {
		const root = setUp( profile, '[data-bmwp-passkeys]', initSetup );
		respond( {
			success: true,
			data: { challenge: 'AQI', user: { id: 'AQ' } },
		} );
		respond( {
			success: true,
			data: { recovery_codes: [ '11111111', '22222222' ] },
		} );
		credentials.create.mockResolvedValue( {
			response: {
				clientDataJSON: bytes( 1 ),
				attestationObject: bytes( 2 ),
			},
		} );

		root.querySelector( '[data-passkey-add]' ).click();
		await flush();

		expect( root.querySelector( '[data-passkey-codes]' ).hidden ).toBe(
			false
		);
		expect( root.querySelector( '[data-passkey-setup]' ).hidden ).toBe(
			true
		);
		expect(
			root.querySelector( '[data-passkey-codes-list]' ).textContent
		).toBe( '11111111 22222222' );
	} );

	it( 'shows why the password was refused, and opens no dialog', async () => {
		const root = setUp( profile, '[data-bmwp-passkeys]', initSetup );
		respond( {
			success: false,
			data: { password_error: 'The password is not correct.' },
		} );

		root.querySelector( '[data-passkey-add]' ).click();
		await flush();

		const { body } = window.fetch.mock.calls[ 0 ][ 1 ];
		const error = root.querySelector( '[data-passkey-password-error]' );
		expect( body.get( 'password' ) ).toBe( 'secret' );
		expect( error.hidden ).toBe( false );
		expect( error.textContent ).toBe( 'The password is not correct.' );
		expect(
			root.querySelector( '[data-passkey-error="failed"]' ).hidden
		).toBe( true );
		expect( credentials.create ).not.toHaveBeenCalled();
	} );

	it.each( [
		[ 'exists', 'InvalidStateError' ],
		[ 'failed', 'SecurityError' ],
	] )( 'shows the "%s" message for %s', async ( message, name ) => {
		const root = setUp( profile, '[data-bmwp-passkeys]', initSetup );
		respond( {
			success: true,
			data: {
				challenge: 'AQI',
				user: { id: 'AQ' },
				excludeCredentials: [ { id: 'Ag', type: 'public-key' } ],
			},
		} );
		credentials.create.mockReturnValue( failWith( name ) );

		root.querySelector( '[data-passkey-add]' ).click();
		await flush();

		const visible = Array.from(
			root.querySelectorAll( '[data-passkey-error]' )
		).filter( ( error ) => ! error.hidden );
		expect( visible.map( ( e ) => e.dataset.passkeyError ) ).toEqual( [
			message,
		] );
		const { publicKey } = credentials.create.mock.calls[ 0 ][ 0 ];
		expect( Array.from( publicKey.excludeCredentials[ 0 ].id ) ).toEqual( [
			2,
		] );
	} );
} );
