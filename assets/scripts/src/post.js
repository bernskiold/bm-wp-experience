/**
 * POST an admin-ajax action and resolve with the decoded JSON response.
 *
 * @param {string} url    The admin-ajax.php URL.
 * @param {Object} fields Form fields to send.
 * @return {Promise<Object>} The decoded JSON response.
 */
export function post( url, fields ) {
	const body = new FormData();

	Object.entries( fields ).forEach( ( [ key, value ] ) => {
		body.append( key, value );
	} );

	return window
		.fetch( url, {
			method: 'POST',
			credentials: 'same-origin',
			body,
		} )
		.then( ( response ) => response.json() );
}
