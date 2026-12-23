/**
 * OAuth2 Client Library with PKCE Support
 *
 * Drop-in browser client for OAuth2 authorization code flow with PKCE (S256).
 * Handles token storage, automatic refresh, and authenticated API requests.
 *
 * This library is designed for PUBLIC clients (browser/mobile apps that cannot
 * keep secrets). For CONFIDENTIAL clients (server-side apps), see the note below.
 *
 * @example
 * const client = new OAuthClient({
 *   authUrl: 'https://auth.example.com',
 *   clientId: 'your-client-id',
 *   redirectUri: 'https://app.example.com/callback',
 *   scope: 'openid',
 *   onSessionExpired: () => window.location.href = '/login'
 * });
 *
 * // Start authorization flow
 * await client.authorize();
 *
 * // In callback page
 * const tokens = await client.handleCallback();
 *
 * // Resume session on page load (starts auto-refresh timer)
 * client.startAutoRefresh();
 *
 * // Make authenticated requests (auto-refreshes if needed)
 * const response = await client.fetchWithToken('/api/resource');
 *
 * ---
 *
 * Confidential Client Authorization Code Flow
 *
 * Server-side apps that can securely store a client secret use the same
 * authorization code flow but exchange the code server-to-server. The browser
 * never sees the tokens.
 *
 * 1. Your server redirects the user's browser to the auth server:
 *    GET /authorize?client_id=ID&redirect_uri=URI&response_type=code
 *        &code_challenge=CHALLENGE&code_challenge_method=S256&scope=SCOPE&state=STATE
 *
 * 2. After login, the auth server redirects back to your server's callback:
 *    GET /your-callback?code=AUTH_CODE&state=STATE
 *
 * 3. Your server exchanges the code (server-to-server, not from the browser):
 *    POST /token
 *    grant_type=authorization_code&code=AUTH_CODE&redirect_uri=URI
 *    &client_id=ID&client_key_id=KEY_ID&client_secret=SECRET&code_verifier=VERIFIER
 *
 * 4. Your server receives access_token + refresh_token in the response,
 *    stores them in its own session, and uses them for API calls.
 *
 * 5. Your server manages token refresh when the access token expires:
 *    POST /token
 *    grant_type=refresh_token&refresh_token=REFRESH_TOKEN
 *    &client_id=ID&client_key_id=KEY_ID&client_secret=SECRET
 *
 *    Confidential clients must authenticate on refresh too (RFC 6749 Section 6) —
 *    the refresh token alone is not sufficient. Public clients (the class this
 *    library implements) hold no secret and send only client_id; PKCE and refresh
 *    token rotation are their protection.
 *
 * PKCE is required for all authorization code clients (OAuth 2.1).
 */

/* How long a cross-tab refresh lock is considered fresh. A tab waiting on another
 * tab's refresh must be willing to wait at least this long, or it will give up on a
 * session that is still perfectly good. */
const LOCK_TTL_MS = 10000;

class OAuthClient {
    /**
     * @param {Object} config - Configuration options
     * @param {string} config.authUrl - Base URL of OAuth2 server
     * @param {string} config.clientId - OAuth2 client ID
     * @param {string} config.redirectUri - Redirect URI for callbacks
     * @param {string} [config.scope='openid'] - OAuth2 scope
     * @param {number} [config.refreshBufferSeconds=60] - Seconds before expiry to trigger proactive refresh
     * @param {Function} [config.onSessionExpired] - Called when session cannot be recovered (refresh token expired/revoked); not for this instance's own logout()
     * @param {Function} [config.onTokenRefresh] - Called after successful token refresh with new token data
     * @param {string} [config.tokenStorage='local'] - Token storage: 'local' (cross-tab) or 'session' (per-tab)
     * @param {string} [config.issuer] - The issuer the server names in its authorization responses (its metadata's issuer), if not authUrl
     */
    constructor(config) {
        this.authUrl = config.authUrl;
        /* The issuer every authorization response must name (RFC 9207): the server's public
         * base URL, which authUrl is unless the app reaches the server by another */
        this.issuer = (config.issuer || config.authUrl || '').replace(/\/+$/, '');
        this.clientId = config.clientId;
        this.redirectUri = config.redirectUri;
        this.scope = config.scope || 'openid';
        /* 0 is a buffer like any other: no early refresh */
        this.refreshBufferSeconds = config.refreshBufferSeconds == null ? 60 : config.refreshBufferSeconds;
        this.onSessionExpired = config.onSessionExpired || null;
        this.onTokenRefresh = config.onTokenRefresh || null;
        this._tokenStorage = config.tokenStorage === 'session' ? sessionStorage : localStorage;

        this.tokenKey = `tokens_${this.clientId}`;
        this.pkceKey = `pkce_${this.clientId}`;
        this._lockKey = `refresh_lock_${this.clientId}`;

        this._refreshTimer = null;
        this._refreshPromise = null;
        /* Set by logout() until a session is stored again: tokens this instance's own
         * logout cleared are not an expired session (_handleSessionExpired) */
        this._loggedOut = false;
        this._destroyed = false;
        this._tabId = Math.random().toString(36).slice(2) + Date.now().toString(36);

        // Listen for token updates from other tabs
        this._onStorage = this._onStorage.bind(this);
        window.addEventListener('storage', this._onStorage);
    }

    /* ======================================================================
     * PKCE Helpers
     * ====================================================================== */

    /**
     * Generate PKCE code_verifier (random base64url string)
     * @private
     */
    _generateCodeVerifier() {
        const array = new Uint8Array(32);
        crypto.getRandomValues(array);
        return btoa(String.fromCharCode.apply(null, array))
            .replace(/\+/g, '-')
            .replace(/\//g, '_')
            .replace(/=/g, '');
    }

    /**
     * Compute PKCE code_challenge from code_verifier using S256
     * @private
     */
    async _generateCodeChallenge(verifier) {
        const encoder = new TextEncoder();
        const data = encoder.encode(verifier);
        const hash = await crypto.subtle.digest('SHA-256', data);
        const base64 = btoa(String.fromCharCode.apply(null, new Uint8Array(hash)));
        return base64
            .replace(/\+/g, '-')
            .replace(/\//g, '_')
            .replace(/=/g, '');
    }

    /* ======================================================================
     * Authorization Flow
     * ====================================================================== */

    /**
     * Start OAuth2 authorization flow with PKCE
     * Redirects browser to authorization endpoint
     */
    async authorize() {
        const codeVerifier = this._generateCodeVerifier();
        const codeChallenge = await this._generateCodeChallenge(codeVerifier);

        // Generate state: client_id + random value for CSRF protection
        // Format: "clientId.randomValue" (defense in depth: validates both)
        const randomValue = this._generateCodeVerifier();
        const state = `${this.clientId}.${randomValue}`;

        // Store random portion for validation in callback
        sessionStorage.setItem(`state_${this.clientId}`, randomValue);
        sessionStorage.setItem(this.pkceKey, codeVerifier);

        const authUrl = `${this.authUrl}/authorize?` +
            `client_id=${encodeURIComponent(this.clientId)}` +
            `&redirect_uri=${encodeURIComponent(this.redirectUri)}` +
            `&response_type=code` +
            `&state=${encodeURIComponent(state)}` +
            `&scope=${encodeURIComponent(this.scope)}` +
            `&code_challenge=${encodeURIComponent(codeChallenge)}` +
            `&code_challenge_method=S256`;

        window.location.href = authUrl;
    }

    /**
     * Handle OAuth2 callback and exchange code for tokens
     * Call this from your callback page
     * @returns {Promise<Object>} Token data {access_token, refresh_token, expires_at}
     * @throws {Error} If authorization failed or parameters invalid
     */
    async handleCallback() {
        const params = new URLSearchParams(window.location.search);
        const code = params.get('code');
        const state = params.get('state');
        const error = params.get('error');

        /* RFC 9207: the server names itself in every authorization response, an error
         * included, and its metadata says so (authorization_response_iss_parameter_supported).
         * One that names another issuer, or none, isn't its: a mix-up, another server's
         * response carried into this flow. It's refused before anything in it is read. */
        const iss = params.get('iss');
        if (iss !== this.issuer) {
            throw new Error(`Authorization response from ${iss ? `issuer ${iss}` : 'no named issuer'}, ` +
                            `not ${this.issuer} - possible mix-up attack`);
        }

        // Check for OAuth errors
        if (error) {
            const errorDesc = params.get('error_description') || 'Authorization failed';
            throw new Error(`OAuth error: ${error} - ${errorDesc}`);
        }

        if (!code || !state) {
            throw new Error('Missing code or state parameter');
        }

        /* state is "<clientId>.<random>". Split on the first dot only: the client_id is
         * the fixed-width half, so everything after the first separator is the random
         * half whatever it happens to contain. */
        const dot = state.indexOf('.');
        if (dot < 0) {
            throw new Error('Invalid state format');
        }
        const stateClientId = state.slice(0, dot);
        const stateRandom = state.slice(dot + 1);

        // Validate client_id matches
        if (stateClientId !== this.clientId) {
            throw new Error('State client_id mismatch - possible CSRF attack');
        }

        // Validate random value matches stored value
        const storedRandom = sessionStorage.getItem(`state_${this.clientId}`);
        if (!storedRandom || stateRandom !== storedRandom) {
            throw new Error('State validation failed - possible CSRF attack');
        }

        // Clean up stored state
        sessionStorage.removeItem(`state_${this.clientId}`);

        // Retrieve PKCE code_verifier
        const codeVerifier = sessionStorage.getItem(this.pkceKey);
        if (!codeVerifier) {
            throw new Error(`PKCE verifier not found for client ${this.clientId}`);
        }

        // Exchange authorization code for tokens
        const response = await fetch(`${this.authUrl}/token`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded'
            },
            body: new URLSearchParams({
                grant_type: 'authorization_code',
                code: code,
                redirect_uri: this.redirectUri,
                client_id: this.clientId,
                code_verifier: codeVerifier
            })
        });

        if (!response.ok) {
            const errorData = await this._safeJson(response);
            throw new Error((errorData && errorData.error) ||
                            `HTTP ${response.status} ${response.statusText}`);
        }

        const tokens = await response.json();

        // Calculate expiration timestamp
        const tokenData = {
            access_token: tokens.access_token,
            refresh_token: tokens.refresh_token,
            expires_at: Date.now() + (tokens.expires_in * 1000)
        };

        // Store tokens, clean up PKCE verifier, schedule refresh
        this.storeTokens(tokenData);
        sessionStorage.removeItem(this.pkceKey);
        this._scheduleRefresh(tokenData);

        // Strip ?code=&state= from the address bar. The code is single-use and already
        // spent, but leaving it in the URL leaves it in browser history, in bookmarks,
        // and in the Referer header of the next outbound request.
        if (window.history && window.history.replaceState) {
            window.history.replaceState({}, document.title, window.location.pathname);
        }

        return tokenData;
    }

    /* ======================================================================
     * Token Storage
     * ====================================================================== */

    /**
     * Store tokens in configured storage backend
     * @param {Object} tokens - Token data to store
     */
    storeTokens(tokens) {
        this._loggedOut = false;
        this._tokenStorage.setItem(this.tokenKey, JSON.stringify(tokens));
    }

    /**
     * Retrieve stored tokens from configured storage backend
     * @returns {Object|null} Token data or null if not found
     */
    getTokens() {
        return this._safeParse(this._tokenStorage.getItem(this.tokenKey));
    }

    /**
     * Parse a value read out of storage without throwing.
     *
     * Storage is shared with every other script on the origin and survives across
     * versions of this library, so its contents are not fully under our control. A
     * single corrupt value must not throw — least of all inside a 'storage' event
     * listener, where the exception surfaces with no useful stack and no caller to
     * catch it. Treat unparseable as absent.
     *
     * @private
     * @param {string|null} raw
     * @returns {Object|null}
     */
    _safeParse(raw) {
        if (!raw) return null;
        try {
            return JSON.parse(raw);
        } catch (e) {
            return null;
        }
    }

    /**
     * Read a JSON response body without throwing on a non-JSON body.
     *
     * An error response does not have to be JSON: a proxy or load balancer in front
     * of the auth server may return an HTML 502/504. Calling response.json() on that
     * throws a SyntaxError, which then masks the real HTTP status in the thrown error.
     *
     * @private
     * @param {Response} response
     * @returns {Promise<Object|null>}
     */
    async _safeJson(response) {
        try {
            return await response.json();
        } catch (e) {
            return null;
        }
    }

    /**
     * Check if stored tokens are expired
     * @param {Object} [tokens] - Token data (if not provided, retrieves from storage)
     * @returns {boolean} True if tokens are expired or missing
     */
    tokensExpired(tokens = null) {
        const tokenData = tokens || this.getTokens();
        if (!tokenData || !tokenData.expires_at) return true;
        return Date.now() >= tokenData.expires_at;
    }

    /**
     * Clear stored tokens, PKCE data, and cancel any scheduled refresh
     *
     * NOTE: this is local-only. It makes *this browser* forget the tokens; it does not
     * make the server forget them. The refresh token stays valid until it expires, so
     * anyone who copied it out of storage keeps a working credential. To actually end
     * the session, call logout().
     */
    clearTokens() {
        this._tokenStorage.removeItem(this.tokenKey);
        sessionStorage.removeItem(this.pkceKey);
        /* Release rather than removeItem: this is reachable while *another* tab holds
         * the lock (an app calling it directly, or _executeRefresh on invalid_grant),
         * and deleting the key outright would stomp that tab's claim and let a third
         * tab start a competing refresh. _releaseRefreshLock() clears it only if this
         * tab is the owner. */
        this._releaseRefreshLock();
        this._cancelRefresh();
    }

    /**
     * Log out: clear local state, then revoke at the server the refresh token, or the
     * access token for a client that issues no refresh token.
     *
     * The revoking is what clearTokens() alone cannot do. Forgetting a token locally
     * leaves it alive server-side for the remainder of its TTL — so "log out" would not
     * actually log anyone out, and a token lifted from storage beforehand would keep
     * working. Revoking any of a grant's refresh tokens revokes all of it, the newest
     * included, and the server refuses what a refresh still in flight makes.
     *
     * Local state goes first, so a refresh in flight finds its token gone and leaves
     * storage alone (_executeRefresh). The revocation is best-effort: if it fails
     * (offline, server down), the user is logged out here all the same. A user who asks
     * to log out must always end up logged out on the device in front of them, whatever
     * the network is doing.
     *
     * @returns {Promise<void>}
     */
    async logout() {
        const tokens = this.getTokens();
        this._loggedOut = true;
        this.clearTokens();

        /* The refresh token, where there is one: revoking it revokes its whole grant,
         * access tokens included. A client that issues none has only the access token,
         * which would otherwise stay valid at the server until it expired. */
        const hint = tokens && tokens.refresh_token ? 'refresh_token' : 'access_token';
        const token = tokens && tokens[hint];
        if (token) {
            try {
                /* keepalive: sent even if the page goes before it's answered, as an app
                 * that moves on once logout() is called may make it */
                await fetch(`${this.authUrl}/revoke`, {
                    method: 'POST',
                    keepalive: true,
                    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                    body: new URLSearchParams({
                        token,
                        token_type_hint: hint,
                        client_id: this.clientId
                    })
                });
            } catch (e) {
                /* Network failure. The local session is already gone — never trap a
                 * user inside a session they have asked to leave. */
            }
        }
    }

    /* ======================================================================
     * Cross-Tab Coordination
     * ====================================================================== */

    /**
     * Handle storage changes from other tabs
     *
     * The 'storage' event fires in all OTHER tabs when localStorage changes.
     * When another tab refreshes tokens, this tab picks up the new tokens
     * and reschedules its refresh timer — preventing redundant refresh
     * requests that would trigger replay detection and revoke the chain.
     *
     * @private
     */
    _onStorage(event) {
        if (event.key !== this.tokenKey) return;

        if (event.newValue) {
            const tokens = this._safeParse(event.newValue);
            if (!tokens) return;  /* Corrupt value — ignore rather than throw in a listener */
            this._loggedOut = false;  /* Another tab holds a session, and this one follows it */
            this._scheduleRefresh(tokens);
            if (this.onTokenRefresh) this.onTokenRefresh(tokens);
        } else {
            // Tokens cleared (logout from another tab)
            this._cancelRefresh();
            this._handleSessionExpired();
        }
    }

    /**
     * Acquire a cross-tab refresh lock using write-then-verify pattern
     *
     * Two tabs may attempt to refresh simultaneously. Both write their tab ID
     * to the same storage key. After a 50ms settle window, whichever
     * tab ID remains in storage is the winner (last-writer-wins). The loser
     * backs off and waits for the winner to complete the refresh.
     *
     * Stale locks (from crashed/closed tabs) expire after 10 seconds.
     *
     * A fresh lock held by THIS tab is refused just like one held by another tab, and
     * that is deliberate. Two concurrent refreshAccessToken() calls can both clear the
     * _refreshPromise guard, since there is an await between that check and the
     * assignment — and letting the second one re-acquire would put two refreshes of the
     * same rotating refresh token in flight. Sending the loser to
     * _waitForRefreshedTokens is slower, but it is the correct outcome.
     *
     * @private
     * @returns {Promise<boolean>} True if this tab acquired the lock
     */
    async _acquireRefreshLock() {
        const now = Date.now();

        // Check for existing fresh lock held by another tab
        const lock = this._safeParse(this._tokenStorage.getItem(this._lockKey));
        if (lock && now - lock.ts < LOCK_TTL_MS) {
            return false;
        }

        // Write our claim
        this._tokenStorage.setItem(this._lockKey,
            JSON.stringify({ tabId: this._tabId, ts: now }));

        // Settle window — let any concurrent writer finish
        await new Promise(r => setTimeout(r, 50));

        // Verify we still hold the lock
        const check = this._safeParse(this._tokenStorage.getItem(this._lockKey));
        return !!check && check.tabId === this._tabId;
    }

    /**
     * Release the refresh lock (only if we own it)
     * @private
     */
    _releaseRefreshLock() {
        const lock = this._safeParse(this._tokenStorage.getItem(this._lockKey));
        if (lock) {
            if (lock.tabId === this._tabId) {
                this._tokenStorage.removeItem(this._lockKey);
            }
        }
    }

    /**
     * Wait for another tab to complete its token refresh
     *
     * Polls storage every 200ms for as long as a lock can be held (LOCK_TTL_MS,
     * 10 seconds). Resolves as soon as the stored tokens change (the
     * other tab finished refreshing). Stops as soon as the lock is gone with the
     * tokens unchanged: that refresh failed and kept them, so nothing more is coming.
     *
     * @private
     * @param {number} originalExpiresAt - expires_at before refresh, used to detect change
     * @returns {Promise<Object>} Updated token data
     * @throws {Error} If tokens are cleared or timeout reached
     */
    async _waitForRefreshedTokens(originalExpiresAt) {
        /* Wait at least as long as the winner tab is allowed to hold the lock. Giving
         * up sooner would mean a slow-but-healthy refresh looks like a dead session. */
        const attempts = Math.ceil(LOCK_TTL_MS / 200);

        for (let i = 0; i < attempts; i++) {
            await new Promise(r => setTimeout(r, 200));
            const tokens = this.getTokens();
            if (!tokens) {
                this._handleSessionExpired();
                throw new Error('Session expired (cleared by another tab)');
            }
            if (tokens.expires_at !== originalExpiresAt) {
                this._scheduleRefresh(tokens);
                return tokens;
            }
            if (!this._tokenStorage.getItem(this._lockKey)) break;
        }

        /* The other refresh never landed new tokens (it stalled, or its request failed).
         * That is not the same as the session being over, whatever the access token's
         * age: the refresh token is kept, and only invalid_grant says it's dead. So use
         * the access token if it's still valid, and otherwise fail this call alone. The
         * caller's next one sends the refresh itself, and hears the real answer. */
        const tokens = this.getTokens();
        if (tokens && tokens.expires_at > Date.now()) {
            return tokens;
        }

        throw new Error('Token refresh did not complete — not clearing session');
    }

    /* ======================================================================
     * Token Refresh
     * ====================================================================== */

    /**
     * Initialize auto-refresh from stored tokens
     *
     * Call this on page load when resuming an existing session.
     * Schedules a proactive refresh before the access token expires.
     * If the access token is already expired, attempts an immediate refresh.
     *
     * @returns {Promise<Object|null>} Fresh token data if immediate refresh occurred, null if timer was scheduled
     */
    async startAutoRefresh() {
        const tokens = this.getTokens();
        if (!tokens || !tokens.refresh_token) return null;

        if (this.tokensExpired(tokens)) {
            return this.refreshAccessToken();
        }

        this._scheduleRefresh(tokens);
        return null;
    }

    /**
     * Exchange refresh token for new access token
     *
     * Handles token rotation: if the server issues a new refresh token,
     * it replaces the stored one. Concurrent calls are deduplicated
     * (only one network request in flight at a time).
     *
     * @returns {Promise<Object>} New token data {access_token, refresh_token, expires_at}
     * @throws {Error} If refresh fails (a dead refresh token also triggers onSessionExpired)
     */
    async refreshAccessToken() {
        // Deduplicate concurrent refresh attempts within this tab
        if (this._refreshPromise) return this._refreshPromise;

        const tokens = this.getTokens();
        if (!tokens || !tokens.refresh_token) {
            this._handleSessionExpired();
            throw new Error('No refresh token available');
        }

        // Acquire cross-tab lock (prevents multiple tabs from refreshing)
        const acquired = await this._acquireRefreshLock();
        if (!acquired) {
            return this._waitForRefreshedTokens(tokens.expires_at);
        }

        this._refreshPromise = this._executeRefresh(tokens.refresh_token);
        try {
            return await this._refreshPromise;
        } finally {
            this._refreshPromise = null;
            this._releaseRefreshLock();
        }
    }

    /**
     * @private
     */
    async _executeRefresh(refreshToken) {
        const response = await fetch(`${this.authUrl}/token`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded'
            },
            body: new URLSearchParams({
                grant_type: 'refresh_token',
                refresh_token: refreshToken,
                client_id: this.clientId
            })
        });

        this._assertStillHeld(refreshToken);

        if (!response.ok) {
            /* Only invalid_grant means the grant itself is dead (revoked, replayed,
             * expired) — that is when the tokens must go. Anything else is no verdict on
             * the refresh token: a 5xx is the server or a proxy having a bad moment, and
             * invalid_target or invalid_scope a request it doesn't cover. Clearing on those
             * would log every user out of every tab during a brief outage, or over a
             * resource server linked to the client, and they would all have to
             * re-authenticate for no reason. Surface the error and let the caller retry
             * instead. */
            const body = await this._safeJson(response);
            const error = body && body.error;
            this._assertStillHeld(refreshToken);
            if (error === 'invalid_grant') {
                this.clearTokens();
                this._handleSessionExpired();
                throw new Error(`Token refresh rejected (HTTP ${response.status})`);
            }
            throw new Error(`Token refresh failed (HTTP ${response.status}${error ? `, ${error}` : ''}) — not clearing session`);
        }

        const data = await response.json();
        const tokenData = {
            access_token: data.access_token,
            refresh_token: data.refresh_token || refreshToken,
            expires_at: Date.now() + (data.expires_in * 1000)
        };

        /* Again: reading the body is a wait of its own */
        this._assertStillHeld(refreshToken);
        this.storeTokens(tokenData);
        this._scheduleRefresh(tokenData);
        if (this.onTokenRefresh && !this._destroyed) this.onTokenRefresh(tokenData);
        return tokenData;
    }

    /**
     * Throw unless storage still holds the refresh token a refresh sent. Anything else
     * means a logout or a new sign-in landed while the refresh was out, in this tab or
     * another: storing would bring back tokens the user is rid of, and clearing on
     * invalid_grant would end a session that isn't this one. Called with no await between it and
     * what it guards.
     *
     * @private
     * @param {string} refreshToken - the refresh token the refresh sent
     */
    _assertStillHeld(refreshToken) {
        const current = this.getTokens();
        if (!current || current.refresh_token !== refreshToken) {
            throw new Error('Tokens changed during the refresh (logged out, or signed in again)');
        }
    }

    /**
     * Schedule a proactive refresh before the access token expires
     * @private
     */
    _scheduleRefresh(tokens) {
        this._cancelRefresh();
        if (this._destroyed || !tokens || !tokens.refresh_token || !tokens.expires_at) return;

        const msUntilExpiry = tokens.expires_at - Date.now();

        /* Never let the buffer swallow the whole lifetime. A token whose TTL is at or
         * below refreshBufferSeconds would otherwise compute a non-positive delay on
         * every pass, and this function — whose entire job is "a refresh is now
         * scheduled" — would return having armed nothing, silently ending the proactive
         * chain and leaving only lazy refresh via fetchWithToken. Capping the buffer at
         * half the remaining life always leaves a positive delay to schedule.
         *
         * Arming a short timer instead would be worse: it would refresh every second for
         * exactly the configuration that triggered the problem. */
        const bufferMs = Math.min(this.refreshBufferSeconds * 1000, msUntilExpiry / 2);
        const refreshIn = msUntilExpiry - bufferMs;

        if (refreshIn <= 0) {
            /* The cap above guarantees refreshIn >= msUntilExpiry / 2, so this is now
             * reachable only for an already-expired token — real clock skew or a
             * server misconfiguration — and refreshing at once is the right response.
             *
             * One residual worth knowing about: reached from the tail of
             * _executeRefresh, _refreshPromise is still set (refreshAccessToken clears
             * it in a finally that has not run yet), so this call dedupes to the
             * in-flight promise and arms nothing. The client then falls back to lazy
             * refresh via fetchWithToken until the next storeTokens. Left as is
             * deliberately: the alternative is arming a timer for a token that is
             * already dead. */
            this.refreshAccessToken().catch(() => {});
            return;
        }

        /* A timer's delay is held in 32 bits, signed: past 2^31 - 1 ms, 24.8 days, it wraps
         * to a negative one, which runs at once, and each token refreshed at once schedules
         * the next. A token that lives longer is refreshed at 24.8 days instead. */
        this._refreshTimer = setTimeout(() => {
            this.refreshAccessToken().catch(() => {});
        }, Math.min(refreshIn, 0x7fffffff));
    }

    /**
     * @private
     */
    _cancelRefresh() {
        if (this._refreshTimer) {
            clearTimeout(this._refreshTimer);
            this._refreshTimer = null;
        }
    }

    /**
     * @private
     */
    _handleSessionExpired() {
        this._cancelRefresh();
        /* Not after this instance's own logout(). A refresh waiting on another tab, or a
         * request answered 401 because the logout revoked its token, then finds the
         * tokens gone, as the user asked. Apps send the user to sign in from here, and
         * doing that mid-logout could cut the revocation short. */
        if (this.onSessionExpired && !this._loggedOut && !this._destroyed) this.onSessionExpired();
    }

    /* ======================================================================
     * Authenticated Requests
     * ====================================================================== */

    /**
     * Make an authenticated fetch request using stored access token
     *
     * Automatically refreshes the access token if expired (when a refresh
     * token is available). Retries once on 401 responses in case the token
     * was revoked server-side between the expiry check and the request.
     *
     * @param {string} url - URL to fetch
     * @param {Object} [options={}] - Fetch options (same as window.fetch)
     * @returns {Promise<Response>} Fetch response
     * @throws {Error} If not authenticated and cannot refresh
     */
    async fetchWithToken(url, options = {}) {
        let tokens = await this._ensureFreshTokens();

        const response = await fetch(url, {
            ...options,
            headers: {
                ...options.headers,
                'Authorization': `Bearer ${tokens.access_token}`
            }
        });

        /* Retry once on 401 — the token may have been revoked server-side between the
         * expiry check and the request.
         *
         * options is replayed verbatim, which is only safe for a re-sendable body. A
         * ReadableStream body is consumed by the first attempt, so replaying it would
         * send an empty body and turn the 401 into a confusing 400. Nothing in this repo
         * passes a stream, and type-gating the retry costs more than the bug is worth —
         * but an app that starts streaming request bodies through fetchWithToken needs
         * to know this retry is not stream-safe. */
        if (response.status === 401 && tokens.refresh_token) {
            tokens = await this.refreshAccessToken();
            return fetch(url, {
                ...options,
                headers: {
                    ...options.headers,
                    'Authorization': `Bearer ${tokens.access_token}`
                }
            });
        }

        return response;
    }

    /**
     * Ensure we have a valid access token, refreshing if necessary
     * @private
     */
    async _ensureFreshTokens() {
        const tokens = this.getTokens();
        if (!tokens) {
            this._handleSessionExpired();
            throw new Error('Not authenticated');
        }

        if (this.tokensExpired(tokens)) {
            if (tokens.refresh_token) {
                return this.refreshAccessToken();
            }
            this._handleSessionExpired();
            throw new Error('Access token expired, no refresh token available');
        }

        return tokens;
    }

    /* ======================================================================
     * Cleanup
     * ====================================================================== */

    /**
     * Cancel scheduled refresh timer
     *
     * Call this when the client instance is no longer needed
     * (e.g., on page unload or when switching accounts).
     *
     * A refresh in flight still lands, and stores its tokens for other tabs (the
     * token it sent is spent). Past that a destroyed instance schedules no refresh
     * and calls none of its callbacks.
     */
    destroy() {
        this._destroyed = true;
        this._cancelRefresh();
        window.removeEventListener('storage', this._onStorage);
    }
}
