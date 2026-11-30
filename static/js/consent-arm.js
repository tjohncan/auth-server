/*
 * The consent pages' Allow and Deny stay inert until the page has really been in front of
 * the user: its window visible and focused for a third of a second, and then a pointer
 * movement, a touch or a key press. A double-click begun on another page, whose second
 * click lands here as this page appears under the pointer (double-clickjacking), finds
 * them inert, and so do Tab and Enter pressed as it appears. Leaving the page, or its
 * window losing focus, starts the wait again.
 *
 * Loaded in the page's head, so the links are inert from the first paint. Without script
 * they work at once, as plain links.
 */
(function () {
    var root = document.documentElement;
    var timer = null;
    var settled = false;

    function hold() {
        root.classList.add('consent-waiting');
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

    function arm() {
        if (settled) root.classList.remove('consent-waiting');
    }

    document.addEventListener('visibilitychange', wait);
    window.addEventListener('focus', wait);
    window.addEventListener('pageshow', wait);
    window.addEventListener('blur', hold);
    ['pointermove', 'pointerdown', 'touchstart', 'keydown'].forEach(function (type) {
        window.addEventListener(type, arm, true);
    });
    /* The stylesheet's pointer-events stops a pointer, not a key: Tab reaches a link, and
       Enter fires its click. So the click itself is refused while waiting, whatever made it. */
    document.addEventListener('click', function (e) {
        if (!root.classList.contains('consent-waiting')) return;
        var link = e.target && e.target.closest ? e.target.closest('.consent-actions a') : null;
        if (link) e.preventDefault();
    }, true);
    wait();
})();
