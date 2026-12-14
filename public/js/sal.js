// Sal, the Recon Workspace mascot. Decorative: it only watches the page, never submits or blocks anything.
(function () {
    'use strict';

    var el = document.querySelector('[data-sal]');
    if (!el) { return; }
    var tilt = el.querySelector('.sal-tilt');
    var eyes = el.querySelector('#mata-buka');
    var W = 48, H = 52, SEAT_TOP = 44, SEAT_RIGHT = 10; // shell bottom is 44px down; the legs hang below it
    var HIDE_KEY = 'shellseek.sal.hidden', PENDING_KEY = 'shellseek.sal.pending';
    var still = window.matchMedia('(prefers-reduced-motion: reduce)');

    var pos = { x: 0, y: 0 };
    var mode = 'seated'; // seated | dragging | swimming
    var asleep = false, busy = false, hidden = false;
    var lastActivity = Date.now();
    var swimFrame = 0, followFrame = 0, sleepTimer = 0, reactTimer = 0;
    var drag = null, pointer = null;

    document.body.appendChild(el); // above every panel, never clipped by one

    function store(area, key, value) {
        try {
            if (value === undefined) { return window[area].getItem(key); }
            if (value === null) { window[area].removeItem(key); } else { window[area].setItem(key, value); }
        } catch (e) { /* storage blocked: Sal simply forgets */ }
        return null;
    }

    // ------------------------------------------------------------ position
    function box() { return document.querySelector('.composer-box'); }
    function seat() {
        var b = box();
        if (!b) { return null; }
        var r = b.getBoundingClientRect();
        return { x: r.right - SEAT_RIGHT - W, y: r.top - SEAT_TOP };
    }
    function place(x, y) {
        pos.x = x; pos.y = y;
        el.style.transform = 'translate3d(' + x.toFixed(1) + 'px,' + y.toFixed(1) + 'px,0)';
    }
    function sit() {
        var s = seat();
        if (s && mode === 'seated') { place(s.x, s.y); }
    }
    // the box moves during the start-screen glide and the page fade: follow it for a moment
    function follow(ms) {
        var until = Date.now() + ms;
        cancelAnimationFrame(followFrame);
        (function step() {
            sit();
            if (Date.now() < until) { followFrame = requestAnimationFrame(step); }
        })();
    }
    function clamp(v, min, max) { return Math.max(min, Math.min(max, v)); }

    // ------------------------------------------------------------ eyes
    function look(tx, ty) {
        if (!eyes) { return; }
        if (tx === null || asleep || mode === 'swimming') { eyes.removeAttribute('transform'); return; }
        var dx = tx - (pos.x + 24), dy = ty - (pos.y + 26);
        var d = Math.sqrt(dx * dx + dy * dy) || 1;
        var reach = Math.min(1, d / 60); // one sprite unit = 2px, the most the eyes move
        var ux = Math.round((dx / d) * reach * 2) / 2, uy = Math.round((dy / d) * reach * 2) / 2;
        eyes.setAttribute('transform', 'translate(' + ux + ' ' + uy + ')');
    }

    // viewport position of the text cursor, measured with an off-screen copy of the textarea
    function caret(area) {
        var copy = document.createElement('div');
        var style = window.getComputedStyle(area);
        ['boxSizing', 'width', 'paddingTop', 'paddingRight', 'paddingBottom', 'paddingLeft', 'borderTopWidth', 'borderLeftWidth',
            'fontFamily', 'fontSize', 'fontWeight', 'lineHeight', 'letterSpacing'].forEach(function (p) { copy.style[p] = style[p]; });
        copy.style.position = 'absolute';
        copy.style.visibility = 'hidden';
        copy.style.left = '-9999px';
        copy.style.whiteSpace = 'pre-wrap';
        copy.style.overflowWrap = 'break-word';
        copy.textContent = area.value.slice(0, area.selectionEnd);
        var mark = document.createElement('span');
        mark.textContent = '​';
        copy.appendChild(mark);
        document.body.appendChild(copy);
        var r = area.getBoundingClientRect();
        var point = { x: r.left + mark.offsetLeft, y: r.top + mark.offsetTop - area.scrollTop + 10 };
        copy.remove();
        return point;
    }

    // ------------------------------------------------------------ sleep
    function sleepAfter() { return parseInt(el.getAttribute('data-sal-sleep-ms'), 10) || 180000; }
    function dozeCheck() {
        if (!asleep && !busy && mode === 'seated' && Date.now() - lastActivity >= sleepAfter()) {
            asleep = true;
            el.classList.add('is-asleep');
            look(null);
        }
    }
    function awake() {
        lastActivity = Date.now();
        if (!asleep) { return; }
        asleep = false;
        el.classList.remove('is-asleep');
        el.classList.add('is-waking');
        setTimeout(function () { el.classList.remove('is-waking'); }, 600);
    }

    // ------------------------------------------------------------ status
    function calm() {
        clearTimeout(reactTimer);
        el.classList.remove('is-thinking', 'is-scanning', 'is-done', 'is-error');
    }
    function work(kind) {
        awake();
        calm();
        busy = true;
        el.classList.add(kind);
    }
    function react(status) {
        if (status !== 'done' && status !== 'error') { return; }
        awake();
        calm();
        el.classList.add('is-' + status);
        reactTimer = setTimeout(calm, status === 'done' ? 2500 : 2200);
    }

    // ------------------------------------------------------------ swim home
    function stopSwim() {
        cancelAnimationFrame(swimFrame);
        el.classList.remove('is-swimming', 'is-spinning');
    }
    function arrive() {
        mode = 'seated';
        el.classList.remove('is-swimming');
        tilt.style.transform = '';
        sit();
        lastActivity = Date.now();
    }
    function bubble() {
        var b = document.createElement('span');
        b.className = 'sal-bubble';
        b.setAttribute('aria-hidden', 'true');
        b.style.transform = 'translate(' + (pos.x + 16 + Math.random() * 16) + 'px,' + (pos.y + 26 + Math.random() * 14) + 'px)';
        document.body.appendChild(b);
        setTimeout(function () { b.remove(); }, 950);
    }
    function swimHome() {
        var home = seat();
        if (!home) { mode = 'seated'; return; }
        var from = { x: pos.x, y: pos.y };
        var distance = Math.hypot(home.x - from.x, home.y - from.y);
        if (still.matches || distance < 4) { arrive(); return; }

        var duration = clamp(distance * 3, 800, 2500);
        var waves = distance > 500 ? 4 : 3;
        var height = clamp(distance / 8, 6, 28);
        var start = null, lastBubble = 0, last = from;
        mode = 'swimming';
        el.classList.add('is-swimming');
        look(null);

        swimFrame = requestAnimationFrame(function step(now) {
            if (start === null) { start = now; }
            var k = Math.min(1, (now - start) / duration);
            var e = 0.5 - Math.cos(Math.PI * k) / 2;
            var to = seat() || home; // the seat may move while swimming
            var vx = to.x - from.x, vy = to.y - from.y;
            var len = Math.hypot(vx, vy) || 1;
            var wave = Math.sin(k * Math.PI * waves) * height * (1 - k);
            var x = clamp(from.x + vx * e - (vy / len) * wave, 0, window.innerWidth - W);
            var y = clamp(from.y + vy * e + (vx / len) * wave, 0, window.innerHeight - H);
            tilt.style.transform = 'rotate(' + clamp((x - last.x) * 5 + (y - last.y) * 2, -35, 35).toFixed(1) + 'deg)';
            last = { x: x, y: y };
            place(x, y);
            if (now - lastBubble > 110) { lastBubble = now; bubble(); }
            if (k < 1) { swimFrame = requestAnimationFrame(step); return; }
            arrive();
            el.classList.add('is-spinning');
            setTimeout(function () { el.classList.remove('is-spinning'); }, 520);
        });
    }

    // ------------------------------------------------------------ drag (mouse and touch)
    el.addEventListener('pointerdown', function (e) {
        if (e.button !== 0) { return; }
        e.preventDefault(); // the textarea keeps the focus
        stopSwim();
        awake();
        drag = { id: e.pointerId, dx: e.clientX - pos.x, dy: e.clientY - pos.y, lastX: e.clientX };
        mode = 'dragging';
        el.classList.add('is-dragging');
    });
    function release(e) {
        if (!drag || e.pointerId !== drag.id) { return; }
        drag = null;
        el.classList.remove('is-dragging');
        tilt.style.transform = '';
        swimHome();
    }
    window.addEventListener('pointerup', release);
    window.addEventListener('pointercancel', release);
    window.addEventListener('pointermove', function (e) {
        if (hidden) { return; }
        pointer = { x: e.clientX, y: e.clientY };
        if (drag && e.pointerId === drag.id) {
            place(clamp(e.clientX - drag.dx, 0, window.innerWidth - W), clamp(e.clientY - drag.dy, 0, window.innerHeight - H));
            tilt.style.transform = 'rotate(' + clamp((e.clientX - drag.lastX) * 2, -25, 25) + 'deg)';
            drag.lastX = e.clientX;
            lastActivity = Date.now();
        } else if (!asleep || Math.hypot(e.clientX - pos.x - 24, e.clientY - pos.y - 26) < 150) {
            awake(); // a sleeping Sal only hears the mouse when it comes close
        }
        look(pointer.x, pointer.y);
    });
    window.addEventListener('pointerdown', function () { awake(); });
    window.addEventListener('wheel', function () { if (!asleep) { lastActivity = Date.now(); } }, { passive: true });
    document.addEventListener('keydown', function () { awake(); });
    document.addEventListener('input', function (e) {
        awake();
        if (e.target && e.target.hasAttribute && e.target.hasAttribute('data-composer-input')) {
            var c = caret(e.target);
            look(c.x, c.y);
        }
    });

    // ------------------------------------------------------------ what the page is doing
    // Runs after the form's own handlers, so a blocked double submit is ignored.
    document.addEventListener('submit', function (e) {
        var form = e.target;
        if (e.defaultPrevented || !form.matches) { return; }
        var kind = null;
        if (form.matches('[data-recon-form]')) {
            kind = 'is-thinking';
            follow(450);
        } else if (form.matches('[data-confirm-form]')) {
            if (form.querySelector('[data-execute], [data-install]')) { kind = 'is-scanning'; }
            else if (form.querySelector('[data-approve]') || form.hasAttribute('data-edit-panel')) { kind = 'is-thinking'; }
        }
        if (!kind) { return; }
        store('sessionStorage', PENDING_KEY, '1');
        work(kind);
    });

    // ------------------------------------------------------------ show / hide
    var hint = document.querySelector('.composer-hint');
    var toggle = document.createElement('button');
    toggle.type = 'button';
    toggle.className = 'sal-toggle';
    toggle.setAttribute('data-sal-toggle', '');
    if (hint) { hint.insertBefore(toggle, hint.firstChild); }

    function run() {
        clearInterval(sleepTimer);
        var paused = document.hidden;
        el.classList.toggle('is-paused', paused);
        if (hidden || paused) { cancelAnimationFrame(followFrame); return; }
        sleepTimer = setInterval(dozeCheck, 1000);
        follow(450);
    }
    function setHidden(value) {
        hidden = value;
        el.hidden = value;
        toggle.textContent = value ? 'Show Sal' : 'Hide Sal';
        store('localStorage', HIDE_KEY, value ? '1' : null);
        if (value) { stopSwim(); drag = null; mode = 'seated'; tilt.style.transform = ''; }
        else { lastActivity = Date.now(); }
        run();
    }
    toggle.addEventListener('click', function () { setHidden(!hidden); });

    document.addEventListener('visibilitychange', run);
    window.addEventListener('resize', sit);
    // page fade and reveal move the box by a few pixels; settle once they end (they can run late in a slow tab)
    document.addEventListener('animationend', sit, true);
    window.addEventListener('scroll', sit, true);
    window.addEventListener('pageshow', function (e) { if (e.persisted) { busy = false; calm(); follow(450); } });
    if (window.ResizeObserver) {
        var observer = new ResizeObserver(function () { sit(); });
        [box(), document.body, document.querySelector('.composer-wrap'), document.querySelector('[data-thread]')]
            .forEach(function (n) { if (n) { observer.observe(n); } });
    }

    setHidden(store('localStorage', HIDE_KEY) === '1');

    // React once to the request this page is the answer of (not when an old entry is reopened from the Log).
    if (store('sessionStorage', PENDING_KEY)) {
        store('sessionStorage', PENDING_KEY, null);
        react(el.getAttribute('data-sal-status')
            || (document.querySelector('.field-error, .alert.tone-deny') ? 'error' : ''));
    }
})();
