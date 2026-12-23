/* The six boxes for an authenticator code (used by login and admin) */

/* Named for a screen reader; the first is where a password manager or a phone fills the
 * code, which it may put there whole */
function totpBoxes() {
    let boxes = '';
    for (let i = 0; i < 6; i++) {
        boxes += `<input type="text" class="totp-digit" inputmode="numeric" aria-label="Digit ${i + 1} of 6"
                         autocomplete="${i === 0 ? 'one-time-code' : 'off'}" required>`;
    }
    return `<div class="totp-container" role="group" aria-label="6-digit code">${boxes}</div>`;
}

/* A digit for each box from this one on, however many come at once */
function spreadDigits(inputs, index, text) {
    const digits = text.replace(/\D/g, '');
    for (let i = 0; i < digits.length && index < 6; i++, index++) {
        inputs[index].value = digits[i];
    }
    inputs[Math.min(index, 5)].focus();
}

function setupDigitInputs(inputs) {
    inputs.forEach((input, index) => {
        input.addEventListener('paste', (e) => {
            e.preventDefault();
            spreadDigits(inputs, index, e.clipboardData.getData('text'));
        });

        /* Text put in without a cancelable beforeinput: autofill sets the value, and a
         * phone's keyboard, or an input method, may compose it. One digit stays where it
         * is and the next box takes over; more are spread, once a composition is done */
        const settle = () => {
            if (/^\d?$/.test(input.value)) {
                if (input.value && index < 5) inputs[index + 1].focus();
                return;
            }
            const text = input.value;
            input.value = '';
            spreadDigits(inputs, index, text);
        };
        input.addEventListener('input', (e) => {
            if (!e.isComposing || input.value.length < 2) settle();
        });
        input.addEventListener('compositionend', settle);

        input.addEventListener('beforeinput', (e) => {
            if (e.inputType === 'insertText') {
                e.preventDefault();
                if (/\d/.test(e.data || '')) spreadDigits(inputs, index, e.data);
            } else if (e.inputType === 'insertFromPaste') {
                /* Handled by paste event above */
            } else if (e.inputType === 'deleteContentBackward') {
                if (input.value === '' && index > 0) {
                    e.preventDefault();
                    inputs[index - 1].focus();
                    inputs[index - 1].value = '';
                }
            }
        });

        input.addEventListener('keydown', (e) => {
            if (e.key === 'ArrowLeft' && index > 0) {
                e.preventDefault();
                inputs[index - 1].focus();
            } else if (e.key === 'ArrowRight' && index < 5) {
                e.preventDefault();
                inputs[index + 1].focus();
            } else if (e.key === 'a' && (e.ctrlKey || e.metaKey)) {
                e.preventDefault();
                inputs[0].focus();
            }
        });

        input.addEventListener('focus', () => input.select());
    });
    inputs[0].focus();
}
