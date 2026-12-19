/*
 * The consent pages' Allow and Deny stay inert until the page has really been in front of
 * the user: its window visible and focused for a third of a second, and then a pointer
 * movement, a touch or a key press. A double-click begun on another page, whose second
 * click lands here as this page appears under the pointer (double-clickjacking), finds
 * them inert, and so do Tab and Enter pressed as it appears. While waiting the links take
 * no focus either, so a Tab pressed then can't leave Allow focused for a later Enter: a
 * keyboard user, like a pointer, acts on the page after it has been in front of them.
 * Leaving the page, or its window losing focus, starts the wait again.
 *
 * Loaded in the page's head, so the links are inert from the first paint. Without script
 * they work at once, as plain links.
 */
(function () {
    var root = document.documentElement;
    var timer = null;
    var settled = false;

    /* The inert attribute takes the links out of the tab order and out of reach. They
       exist once the body is parsed; until then the stylesheet and the click refusal below
       hold them. A link focused when it turns inert loses its focus. */
    function inert(on) {
        var actions = document.querySelectorAll('.consent-actions');
        for (var i = 0; i < actions.length; i++) {
            if (on) actions[i].setAttribute('inert', '');
            else actions[i].removeAttribute('inert');
        }
    }

    function hold() {
        root.classList.add('consent-waiting');
        inert(true);
        settled = false;
        if (timer) {
            clearTimeout(timer);
            timer = null;
        }
    }

    function wait() {
        hold();
        if (document.visibilityState !== 'visible' || !document.hasFocus()) return;
        timer = setTimeout(function () {
            timer = null;
            settled = true;
        }, 333);
    }

    /* Run in the capture phase, before the event's own action: a Tab that arms the links
       then moves focus to them, and a key that arms them can't also activate one the wait
       kept unfocused */
    function arm() {
        if (!settled) return;
        root.classList.remove('consent-waiting');
        inert(false);
    }

    document.addEventListener('visibilitychange', wait);
    window.addEventListener('focus', wait);
    window.addEventListener('pageshow', wait);
    window.addEventListener('blur', hold);
    document.addEventListener('DOMContentLoaded', function () {
        if (root.classList.contains('consent-waiting')) inert(true);
    });
    ['pointermove', 'pointerdown', 'touchstart', 'keydown'].forEach(function (type) {
        window.addEventListener(type, arm, true);
    });
    /* The stylesheet's pointer-events stops a pointer, not a key: Tab reaches a link, and
       Enter fires its click. So the click itself is refused while waiting, whatever made it:
       the backstop where inert isn't supported, and before the body is parsed. */
    document.addEventListener('click', function (e) {
        if (!root.classList.contains('consent-waiting')) return;
        var link = e.target && e.target.closest ? e.target.closest('.consent-actions a') : null;
        if (link) e.preventDefault();
    }, true);
    wait();
})();
