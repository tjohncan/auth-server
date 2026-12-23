function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML.replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

/* A reply's JSON. A refusal that has none is a proxy's own page, at one of its limits or
   with the server away, so say what to do about either */
async function replyOf(response) {
    if (response.ok) return response.json();
    return response.json().catch(() => ({
        error: 'Too many attempts from your network, or the server is busy. Wait a minute and try again.'
    }));
}

// Parse ?return= parameter from URL (validated to prevent open redirect)
function getReturnUrl() {
    const params = new URLSearchParams(window.location.search);
    const raw = params.get('return') || '/admin';
    // Resolve it as navigation will, keep it only if it stays on this origin, and
    // return that resolved URL whole. Navigation would read any piece of it again,
    // and differently: the parser drops tabs and newlines, reads a backslash as a
    // slash, and resolves "/.//evil.example" to the path "//evil.example", which
    // on its own names another host.
    try {
        const url = new URL(raw, window.location.origin);
        if (url.origin === window.location.origin) return url.href;
    } catch (e) {
        /* Not a URL at all */
    }
    return '/admin';
}

/* Carry authorize context to passwordless login link */
(function updatePasswordlessLink() {
    const link = document.getElementById('passwordlessLink');
    if (!link) return;
    const returnUrl = new URL(getReturnUrl(), window.location.origin);
    if (returnUrl.pathname === '/authorize' && returnUrl.search) {
        const qs = returnUrl.search.substring(1);
        link.href = '/request-passwordless-login?return_to=' + encodeURIComponent(qs);
    }
})();

/* Check if redirected here for MFA challenge (mfa_step=1) */
(async function checkMfaStep() {
    const params = new URLSearchParams(window.location.search);
    if (params.get('mfa_step') !== '1') return;

    try {
        const res = await fetch('/api/user/mfa/methods');
        if (!res.ok) return; /* No valid session - show normal login */

        const data = await res.json();
        const confirmed = (data.methods || []).filter(m => m.is_confirmed);
        if (confirmed.length === 0) return; /* No confirmed methods - show normal login */

        /* Remap fields to match what showMfaStep expects (type, not mfa_method) */
        const methods = confirmed.map(m => ({
            id: m.id,
            type: m.type,
            display_name: m.display_name
        }));

        showMfaStep(methods);
    } catch (e) {
        /* Fetch failed - fall through to normal login */
    }
})();

document.getElementById('loginForm').addEventListener('submit', async (e) => {
    e.preventDefault();

    const idEl = document.getElementById('id');
    if (!idEl) return; /* MFA step has replaced the form */
    const username = idEl.value;
    const password = document.getElementById('password').value;
    const messageEl = document.getElementById('message');
    const submitBtn = e.target.querySelector('button[type="submit"]');

    submitBtn.disabled = true;

    try {
        const response = await fetch('/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, password })
        });

        const data = await replyOf(response);

        if (response.ok) {
            if (data.mfa_required && data.mfa_methods && data.mfa_methods.length > 0) {
                showMfaStep(data.mfa_methods);
            } else {
                window.location.href = getReturnUrl();
            }
        } else {
            submitBtn.disabled = false;
            messageEl.textContent = 'Error: ' + (data.error || 'Login failed');
        }
    } catch (err) {
        submitBtn.disabled = false;
        messageEl.textContent = 'Error: ' + err.message;
    }
});

function showMfaStep(methods) {
    const form = document.getElementById('loginForm');
    const messageEl = document.getElementById('message');
    messageEl.textContent = '';

    let useRecoveryCode = false;

    function renderMfaForm() {
        /* Build method options (auto-select if only one) */
        let methodSelect = '';
        if (!useRecoveryCode && methods.length > 1) {
            methodSelect = '<div class="form-field"><label for="mfaMethod">Method</label>'
                + '<select id="mfaMethod">';
            for (const m of methods) {
                methodSelect += `<option value="${escapeHtml(m.id)}">${escapeHtml(m.display_name)} (${escapeHtml(m.type)})</option>`;
            }
            methodSelect += '</select></div>';
        }

        const toggleText = useRecoveryCode ? 'Use authenticator code instead' : 'Use recovery code instead';

        let codeInput;
        if (useRecoveryCode) {
            /* Plain, so any keyboard, input method, autofill or paste works. A code works
               once, so showing it as it's typed gives little away */
            codeInput = `
                <div class="form-field">
                    <label for="recoveryCode">Recovery Code</label>
                    <input type="text" id="recoveryCode" name="recoveryCode" placeholder="20-character recovery code"
                           autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false"
                           class="recovery-input" required>
                </div>
            `;
        } else {
            codeInput = `
                <div class="form-field">
                    <label class="text-center">Authenticator Code</label>
                    ${totpBoxes()}
                </div>
            `;
        }

        form.innerHTML = `
            <p class="mfa-prompt text-center">Enter your ${useRecoveryCode ? 'recovery code' : 'authenticator code'} to continue.</p>
            ${methodSelect}
            ${codeInput}
            <button type="submit" class="btn-blue">Verify</button>
            <div class="help-text">
                <a href="#" id="toggleMfaMode">${toggleText}</a>
            </div>
        `;

        document.getElementById('toggleMfaMode').addEventListener('click', (e) => {
            e.preventDefault();
            useRecoveryCode = !useRecoveryCode;
            messageEl.textContent = '';
            renderMfaForm();
        });

        /* Setup TOTP digit input handlers if not using recovery code */
        if (!useRecoveryCode) {
            setupDigitInputs(document.querySelectorAll('.totp-digit'));
        } else {
            document.getElementById('recoveryCode').focus();
        }
    }

    renderMfaForm();

    const defaultMethodId = methods[0].id;

    form.addEventListener('submit', async (e) => {
        e.preventDefault();

        /* Collect code from inputs */
        let code;
        if (useRecoveryCode) {
            /* Copied with the space or line end around it */
            code = document.getElementById('recoveryCode').value.trim();
        } else {
            /* Collect from 6 digit boxes */
            const digitInputs = document.querySelectorAll('.totp-digit');
            code = Array.from(digitInputs).map(input => input.value).join('');
        }

        /* Validate code length */
        if (useRecoveryCode && code.length !== 20) {
            messageEl.textContent = 'Recovery code must be 20 characters.';
            return;
        }
        if (!useRecoveryCode && code.length !== 6) {
            messageEl.textContent = 'Please enter all 6 digits.';
            return;
        }

        const submitBtn = e.target.querySelector('button[type="submit"]');
        submitBtn.disabled = true;

        try {
            let res, data;
            if (useRecoveryCode) {
                res = await fetch('/api/user/mfa/recover', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ recovery_code: code })
                });
                data = await replyOf(res);
            } else {
                const methodId = methods.length > 1
                    ? document.getElementById('mfaMethod').value
                    : defaultMethodId;
                res = await fetch('/api/user/mfa/verify', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ method_id: methodId, code })
                });
                data = await replyOf(res);
            }

            if (res.ok && data.valid) {
                window.location.href = getReturnUrl();
            } else {
                submitBtn.disabled = false;
                messageEl.textContent = data.error || 'Invalid code, please try again.';
            }
        } catch (err) {
            submitBtn.disabled = false;
            messageEl.textContent = 'Error: ' + err.message;
        }
    });
}
