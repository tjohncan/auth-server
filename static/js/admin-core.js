const HOST = window.location.origin;
const CALLBACK_URL = `${HOST}/callback`;
const API_URL = `${HOST}/api`;

/* OAuthClient instance (set during init) */
let oauthClient = null;

// ===== Utility Functions =====

function getClientId() {
    const params = new URLSearchParams(window.location.search);
    return params.get('client_id');
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML.replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function createOAuthClient(clientId) {
    return new OAuthClient({
        authUrl: HOST,
        clientId: clientId,
        redirectUri: CALLBACK_URL,
        scope: 'openid',
        onSessionExpired: () => { window.location.href = '/login?return=' + encodeURIComponent(window.location.pathname + window.location.search); }
    });
}

/* Normalize UUID by stripping hyphens and validating */
function normalizeUUID(uuid) {
    if (!uuid) return null;
    const stripped = uuid.replace(/-/g, '');
    if (!/^[0-9a-fA-F]{32}$/.test(stripped)) return null;
    return stripped.toLowerCase();
}

/* Format UUID with hyphens (8-4-4-4-12) */
function formatUUID(hex) {
    if (!hex || hex.length !== 32) return hex;
    return hex.slice(0,8) + '-' + hex.slice(8,12) + '-' +
           hex.slice(12,16) + '-' + hex.slice(16,20) + '-' + hex.slice(20);
}

/* Create a copy button with feedback animation */
function createCopyButton(textToCopy) {
    const btn = document.createElement('button');
    btn.textContent = 'copy';
    btn.className = 'copy-inline';

    btn.onclick = function() {
        if (btn.disabled) return;
        navigator.clipboard.writeText(textToCopy).then(() => {
            btn.textContent = '\u2713 copied!';
            btn.classList.add('copied');
            btn.disabled = true;
            setTimeout(() => {
                btn.textContent = 'copy';
                btn.classList.remove('copied');
                btn.disabled = false;
            }, 3000);
        }).catch(err => {
            console.error('Copy failed:', err);
            showAlert('Failed to copy to clipboard');
        });
    };

    return btn;
}

/* Lazy load QR code library only when needed for MFA enrollment. The page names the file,
 * not this script: only a page's links are given the version of what they load (static.c) */
function ensureQRCodeLoaded() {
    return new Promise((resolve, reject) => {
        if (window.QRCode) { resolve(); return; }
        const script = document.createElement('script');
        script.src = document.body.dataset.qrcode;
        script.onload = () => resolve();
        script.onerror = () => reject(new Error('Failed to load QR code library'));
        document.head.appendChild(script);
    });
}

// ===== API Helpers =====

/* Turn a non-OK response into a thrown Error.
 *
 * Two are not errors to show, but the login page's to settle, which returns here
 * afterwards. A session that's over: the tokens that open this page can outlive it,
 * renewed at every visit, and the page would go on opening with nothing on it. And
 * a session that logged in with a password alone, for a user who has MFA enrolled,
 * refused MFA management: the login page runs the MFA step for an existing session
 * (mfa_step=1). Told by their messages, since a wrong current password is a 401 too.
 * The return keeps this page's query, so the client the console was opened for is
 * still selected when the user comes back. */
async function apiFail(response) {
    /* Not JSON: a proxy's own page, at one of its limits or with the server away */
    const error = await response.json().catch(() => ({
        error: `the server is busy or out of reach (HTTP ${response.status}). Wait a minute and try again.`
    }));
    const over = response.status === 401 &&
        (error.error === 'Authentication required' || error.error === 'Invalid or expired session');
    const owesMFA = response.status === 403 && error.error === 'MFA verification required';
    if (over || owesMFA) {
        /* replace, not href: Back must not land on the page that bounces again.
           Never settle: a throw here would run the caller's catch and flash its
           error alert while the page is already navigating away. */
        window.location.replace((owesMFA ? '/login?mfa_step=1&return=' : '/login?return=') +
            encodeURIComponent(window.location.pathname + window.location.search));
        return new Promise(() => {});
    }
    throw new Error(error.error || `HTTP ${response.status}`);
}

async function api(method, endpoint, data) {
    const options = { method, credentials: 'include' };
    if (data !== undefined) {
        options.headers = { 'Content-Type': 'application/json' };
        options.body = JSON.stringify(data);
    }
    const response = await fetch(`${API_URL}${endpoint}`, options);
    if (!response.ok) await apiFail(response);
    return response.json();
}

const apiGet = (endpoint) => api('GET', endpoint);
const apiPost = (endpoint, data) => api('POST', endpoint, data);
const apiPut = (endpoint, data) => api('PUT', endpoint, data);
const apiDelete = (endpoint, data) => api('DELETE', endpoint, data);

// ===== UI Helpers =====

let modalCount = 0;

/* A dialog over the page. The browser keeps the keyboard and a screen reader inside it,
   closes the topmost one on Escape, and puts the focus back where it was. showsOnce: what
   it holds can't be shown again, so only a button of its own closes it. */
function showModal(title, content, { showsOnce = false } = {}) {
    const modal = document.createElement('dialog');
    modal.className = 'modal';
    modal.innerHTML = `${title ? `<h3 class="no-margin">${escapeHtml(title)}</h3>` : ''}${content}`;

    /* Its name, for a screen reader: the title, or a message's own words */
    const name = modal.querySelector('h3, .modal-message');
    if (name) {
        name.id = `modalName${++modalCount}`;
        modal.setAttribute('aria-labelledby', name.id);
    }

    let closeCallback = null;
    modal.addEventListener('close', () => {
        modal.remove();
        if (closeCallback) closeCallback();
    });
    if (showsOnce) {
        modal.setAttribute('closedby', 'none');
        modal.addEventListener('cancel', (e) => e.preventDefault());  /* browsers without closedby */
    }

    document.body.appendChild(modal);
    modal.showModal();

    return {
        modal,
        close: () => modal.close(),
        onClose: (cb) => { closeCallback = cb; }
    };
}

function showAlert(message) {
    return new Promise(resolve => {
        const { modal, close, onClose } = showModal('', `
            <p class="modal-message">${escapeHtml(message)}</p>
            <div class="modal-actions-end">
                <button class="btn-blue btn-xl">OK</button>
            </div>
        `);
        onClose(resolve);
        modal.querySelector('button').addEventListener('click', close);
    });
}

function showConfirm(message) {
    return new Promise(resolve => {
        const { modal, close, onClose } = showModal('', `
            <p class="modal-message">${escapeHtml(message)}</p>
            <div class="modal-actions-end">
                <button class="confirm-yes btn-red btn-modal">Confirm</button>
                <button class="confirm-no btn-gray btn-modal">Cancel</button>
            </div>
        `);
        let confirmed = false;
        onClose(() => resolve(confirmed));
        modal.querySelector('.confirm-yes').addEventListener('click', () => { confirmed = true; close(); });
        modal.querySelector('.confirm-no').addEventListener('click', close);
    });
}

// ===== Form Builders =====

function formField(label, name, value = '', type = 'text', required = false, readonly = false, maxlength = 0) {
    const req = required ? ' <span class="text-error">*</span>' : '';
    const ro = readonly ? ' readonly' : '';
    const rq = required ? ' required' : '';
    const ml = maxlength > 0 ? ` maxlength="${maxlength}"` : '';
    return `
        <div class="mb-md">
            <label class="form-label" for="field-${name}">${escapeHtml(label)}${req}</label>
            <input type="${type}" id="field-${name}" name="${name}" value="${escapeHtml(value)}"
                   class="form-input"${ro}${rq}${ml}>
        </div>
    `;
}

function formTextarea(label, name, value = '', required = false, maxlength = 0) {
    const req = required ? ' <span class="text-error">*</span>' : '';
    const ml = maxlength > 0 ? ` maxlength="${maxlength}"` : '';
    return `
        <div class="mb-md">
            <label class="form-label" for="field-${name}">${escapeHtml(label)}${req}</label>
            <textarea id="field-${name}" name="${name}"
                      class="form-input"${ml}>${escapeHtml(value)}</textarea>
        </div>
    `;
}

function formCheckbox(label, name, checked = false) {
    const chk = checked ? ' checked' : '';
    return `
        <div class="mb-md">
            <label class="flex-center clickable">
                <input type="checkbox" name="${name}"${chk} class="mr-sm">
                ${escapeHtml(label)}
            </label>
        </div>
    `;
}

function formSelect(label, name, options, value = '', required = false) {
    const req = required ? ' <span class="text-error">*</span>' : '';
    const opts = options.map(opt =>
        `<option value="${escapeHtml(opt.value)}" ${opt.value === value ? 'selected' : ''}>${escapeHtml(opt.label)}</option>`
    ).join('');
    return `
        <div class="mb-md">
            <label class="form-label" for="field-${name}">${escapeHtml(label)}${req}</label>
            <select id="field-${name}" name="${name}" class="form-input">${opts}</select>
        </div>
    `;
}

function formatDuration(seconds) {
    if (seconds == null || seconds < 0) return 'Unlimited';
    const units = [[86400, 'day'], [3600, 'hour'], [60, 'minute'], [1, 'second']];
    for (const [divisor, unit] of units) {
        if (seconds >= divisor && seconds % divisor === 0) {
            const count = seconds / divisor;
            return count === 1 ? `1 ${unit}` : `${count} ${unit}s`;
        }
    }
    return `${seconds} seconds`;
}

/* A duration's presets, then Custom... for a number of seconds from min up, which
   the box then requires: an empty one would send null, which the server takes as
   left out. A stored value that isn't a preset shows in the custom box, so the
   form shows what saving sends; one under min is flagged there, and the form
   won't submit. */
function formDuration(label, name, value, presets, required = false, min = 1) {
    const req = required ? ' <span class="text-error">*</span>' : '';
    const numValue = parseInt(value, 10) || 0;
    const isPreset = presets.some(p => p.value === numValue);
    const showCustom = !isPreset;

    const opts = presets.map(p =>
        `<option value="${p.value}" ${p.value === numValue ? 'selected' : ''}>${p.label || formatDuration(p.value)}</option>`
    ).join('');

    return `
        <div class="mb-md">
            <label class="form-label" for="field-${name}">${escapeHtml(label)}${req}</label>
            <div class="flex-center">
                <select id="field-${name}" data-duration-for="${name}" data-duration-min="${min}" class="form-input flex-fill">
                    ${opts}
                    <option value="custom" ${showCustom ? 'selected' : ''}>Custom...</option>
                </select>
                <input type="number" name="${name}" aria-label="${escapeHtml(label)}, in seconds" value="${numValue}"${showCustom ? ` min="${min}" required` : ''}
                       class="form-input input-narrow${showCustom ? '' : ' hidden'}">
                <span class="text-muted text-sm${showCustom ? '' : ' hidden'}" data-duration-unit="${name}">seconds</span>
            </div>
        </div>
    `;
}

// ===== Event Delegation =====

document.addEventListener('click', function(e) {
    const target = e.target.closest('[data-action]');
    if (!target) return;

    const action = target.dataset.action;

    if (target.tagName === 'A') e.preventDefault();

    /* One that fails before a dialog of its own is up (a list it needs, once the session
       has ended, say) tells the user, rather than leaving a button that does nothing */
    runAction(action, target).catch(error => showAlert('Error: ' + error.message));
});

/* The action's promise, so that its failure reaches the caller */
async function runAction(action, target) {
    switch (action) {
        case 'logout': return logout();
        case 'switch-tab': return switchTab(target.dataset.tab);
        case 'show-change-username': return showChangeUsername();
        case 'show-change-password': return showChangePassword();
        case 'show-mfa-setup': return showMFASetup();
        case 'mfa-add-device': return showMFAAddDevice();
        case 'mfa-delete-method': return mfaDeleteMethod(target.dataset.id);
        case 'mfa-resume-confirm': return showMFAResumeConfirm(target.dataset.id);
        case 'mfa-regenerate-codes': return mfaRegenerateCodes();
        case 'toggle-mfa-require': return toggleMfaRequire();
        case 'toggle-passwordless': return togglePasswordless();
        case 'add-email': return addEmail();
        case 'delete-email': return deleteEmail(target.dataset.email);
        case 'set-primary-email': return setPrimaryEmail(target.dataset.email);
        case 'unset-primary-email': return unsetPrimaryEmail();
        case 'verify-email': return requestEmailVerification(target.dataset.email);
        case 'show-connected-apps': return loadConnectedApps();
        case 'disconnect-app': return disconnectApp(target.dataset.clientId, target.dataset.host);
        case 'select-setup': return selectSetup(target.dataset.clientId);
        case 'navigate-org-list': return navigateToOrgList();
        case 'navigate-to-org': return navigateToOrg(target.dataset.id);
        case 'navigate-to-rs': return navigateToResourceServer(target.dataset.id);
        case 'navigate-to-client': return navigateToClient(target.dataset.id);
        case 'edit-organization': return editOrganization(target.dataset.id);
        case 'edit-resource-server': return editResourceServer(target.dataset.id);
        case 'edit-client': return editClient(target.dataset.id);
        case 'create-resource-server': return createResourceServer(target.dataset.orgId);
        case 'create-client': return createClient(target.dataset.orgId);
        case 'create-rs-key': return createResourceServerKey(target.dataset.rsId);
        case 'create-client-key': return createClientKey(target.dataset.clientId);
        case 'revoke-rs-key': return revokeResourceServerKey(target.dataset.id);
        case 'revoke-client-key': return revokeClientKey(target.dataset.id);
        case 'add-redirect-uri': return addRedirectURI(target.dataset.clientId);
        case 'delete-redirect-uri': return deleteRedirectURI(target.dataset.clientId, target.dataset.uri);
        case 'link-client-to-rs': return linkClientToRS(target.dataset.clientId);
        case 'link-rs-to-client': return linkRSToClient(target.dataset.rsId);
        case 'unlink-client-from-rs': return unlinkClientFromRS(target.dataset.clientId, target.dataset.rsId);
        case 'close-modal': return target.closest('dialog').close();
        case 'fetch-userinfo': return fetchUserInfo();
    }
}

document.addEventListener('change', function(e) {
    const target = e.target.closest('[data-action]');
    if (!target) return;
    switch (target.dataset.action) {
        case 'set-org-filter':
            orgMgmt.filter = target.dataset.filter;
            renderOrgManagement('adminSection');
            break;
        case 'set-rs-filter':
            orgMgmt.rsFilter = target.dataset.filter;
            renderOrgManagement('adminSection');
            break;
        case 'set-client-filter':
            orgMgmt.clientFilter = target.dataset.filter;
            renderOrgManagement('adminSection');
            break;
    }
});

// ===== Picker =====

/* The picker's card, hidden until there's something to say: the way in for most is a
   redirect, with nothing to choose */
function showPickerCard(html) {
    document.getElementById('pickerContent').innerHTML = html;
    document.getElementById('pickerOverlay').style.display = 'block';
}

async function showPicker() {
    try {
        const response = await fetch(
            `/api/user/management-setups?callback_url=${encodeURIComponent(CALLBACK_URL)}&api_url=${encodeURIComponent(API_URL)}`,
            { credentials: 'include' }
        );

        if (response.status === 401) {
            window.location.replace('/login?return=' + encodeURIComponent('/admin'));
            return;
        }

        /* Logged in with the password but MFA not completed: the login page
           runs the MFA step for the existing session and comes back here. */
        if (response.status === 403) {
            window.location.replace('/login?mfa_step=1&return=' + encodeURIComponent('/admin'));
            return;
        }

        if (!response.ok) {
            showPickerCard(`<p>Error: HTTP ${response.status}</p>`);
            return;
        }

        const data = await response.json();

        if (!data.setups || data.setups.length === 0) {
            showPickerCard('<p>No management setups found. Contact your administrator.</p>');
            return;
        }

        if (data.setups.length === 1) {
            selectSetup(data.setups[0].client_id);
            return;
        }

        let html = '<h2>Select Management Client</h2>';
        html += '<p>Choose which management UI client to use for API access:</p>';
        html += '<ul class="plain-list">';

        data.setups.forEach(setup => {
            html += `
                <li class="picker-item">
                    <strong>${escapeHtml(setup.org_display_name)}</strong> <small>(${escapeHtml(setup.org_code_name)})</small><br>
                    <small>Client: ${escapeHtml(setup.client_display_name)}</small><br>
                    <button data-action="select-setup" data-client-id="${escapeHtml(setup.client_id)}" class="mt-md">Connect</button>
                </li>
            `;
        });

        html += '</ul>';
        html += '<p class="section-heading text-center"><a href="/">← Home</a></p>';
        showPickerCard(html);

    } catch (err) {
        showPickerCard('<p>Error: ' + escapeHtml(err.message) + '</p>' +
            '<p><a href="/admin">Try again</a></p>');
    }
}

function selectSetup(clientId) {
    window.location.replace(`/admin?client_id=${clientId}`);
}

// ===== Tab Management =====

let activeTab = 'profile';
let isOrgAdmin = false;
let orgsAsked = false;

function switchTab(tab) {
    activeTab = tab;
    const profileSection = document.getElementById('profileSection');
    const adminSection = document.getElementById('adminSection');
    const profileHeading = document.getElementById('profileHeading');
    const adminHeading = document.getElementById('adminHeading');
    const tabProfile = document.getElementById('tabProfile');
    const tabAdmin = document.getElementById('tabAdmin');

    if (tab === 'profile') {
        profileSection.style.display = 'block';
        adminSection.style.display = 'none';
        profileHeading.style.display = isOrgAdmin ? 'none' : 'block';
        tabProfile.classList.add('active');
        tabAdmin.classList.remove('active');
    } else {
        profileSection.style.display = 'none';
        adminSection.style.display = 'block';
        adminHeading.style.display = 'none';
        tabAdmin.classList.add('active');
        tabProfile.classList.remove('active');
        /* The organizations are asked for when their tab is first opened */
        if (!orgsAsked) {
            orgsAsked = true;
            renderOrgManagement();
        }
    }
}

// ===== Dashboard & Initialization =====

async function logout() {
    /* POST /logout ends the sign-in session the console's API calls run on. Each
     * stored client's OAuthClient.logout() clears its tokens and revokes them at the
     * server (the refresh token, or the access token where there's none), not just
     * forgets them: one copied out of storage beforehand would keep working until it
     * expired. All of it starts before the first await, and the requests are kept
     * alive, so none is lost if the page goes before they're answered: a slow
     * revocation, or a redirect from elsewhere on the page. */
    const pending = [
        fetch(`${HOST}/logout`, { method: 'POST', credentials: 'include', keepalive: true })
            .catch(error => console.error('Logout error:', error))
    ];
    const clientIds = [];
    for (let i = 0; i < localStorage.length; i++) {
        const key = localStorage.key(i);
        if (key.startsWith('tokens_')) clientIds.push(key.slice('tokens_'.length));
    }
    for (const clientId of clientIds) {
        const client = oauthClient && oauthClient.clientId === clientId
            ? oauthClient : createOAuthClient(clientId);
        pending.push(client.logout().finally(() => {
            if (client !== oauthClient) client.destroy();
        }));
    }

    const keysToRemove = [];
    for (let i = 0; i < localStorage.length; i++) {
        const key = localStorage.key(i);
        if (key.startsWith('tokens_') || key.startsWith('pkce_')) {
            keysToRemove.push(key);
        }
    }
    keysToRemove.forEach(key => localStorage.removeItem(key));

    await Promise.allSettled(pending);
    window.location.href = '/login';
}

async function showDashboard(clientId) {
    const normalizedId = normalizeUUID(clientId);
    document.getElementById('clientInfo').textContent = normalizedId ? formatUUID(normalizedId) : clientId;

    /* Side by side: none needs another's answer, and each shows its own failure */
    const [profile] = await Promise.all([loadProfile(), loadEmails(), loadOrganizations()]);
    if (profile) {
        document.getElementById('userInfo').textContent = formatUUID(profile.user_id);
    }
    /* Connected apps only where agents sign in, and only when asked for: the page costs a
       server without them nothing, and one with them nothing until the user looks */
    const connectedApps = document.getElementById('connectedAppsSection');
    if (connectedApps && profile && profile.client_id_documents === true) {
        connectedApps.hidden = false;
    }

    document.getElementById('dashboard').style.display = 'block';
}

async function init() {
    const clientId = getClientId();

    if (!clientId) {
        await showPicker();
        return;
    }

    const client = createOAuthClient(clientId);
    oauthClient = client;

    try {
        await client.startAutoRefresh();
    } catch (e) {
        await client.authorize();
        return;
    }

    if (client.tokensExpired()) {
        await client.authorize();
        return;
    }

    await showDashboard(clientId);
}
