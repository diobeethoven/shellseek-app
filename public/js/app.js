// ShellSeek UI helpers (no dependencies, no network calls).
// Progressive enhancement only: every form and link works without JS.
(function () {
    'use strict';

    // ------------------------------------------------------------ sidebar
    var toggles = document.querySelectorAll('[data-menu-toggle]');
    function setNav(open) {
        document.body.classList.toggle('nav-open', open);
        toggles.forEach(function (t) { t.setAttribute('aria-expanded', open ? 'true' : 'false'); });
    }
    toggles.forEach(function (t) {
        t.addEventListener('click', function () { setNav(!document.body.classList.contains('nav-open')); });
    });
    document.querySelectorAll('[data-menu-close]').forEach(function (el) {
        el.addEventListener('click', function () { setNav(false); });
    });

    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') {
            setNav(false);
        }
    });

    // ------------------------------------------------------------ copy buttons
    document.querySelectorAll('[data-copy]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            if (!navigator.clipboard) { return; }
            navigator.clipboard.writeText(btn.getAttribute('data-copy')).then(function () {
                btn.textContent = 'Copied';
                btn.classList.add('copied');
                setTimeout(function () { btn.textContent = 'Copy'; btn.classList.remove('copied'); }, 1500);
            });
        });
    });

    // ------------------------------------------------------------ auto-submit filters
    document.querySelectorAll('select[data-autosubmit]').forEach(function (sel) {
        sel.addEventListener('change', function () { sel.form.submit(); });
    });

    // ------------------------------------------------------------ confirm destructive forms
    document.querySelectorAll('form[data-confirm]').forEach(function (f) {
        f.addEventListener('submit', function (e) {
            if (!window.confirm(f.getAttribute('data-confirm'))) { e.preventDefault(); }
        });
    });

    // ------------------------------------------------------------ confirmation card
    document.documentElement.classList.add('js');
    document.querySelectorAll('[data-confirm-card]').forEach(function (card) {
        var panel = card.querySelector('[data-edit-panel]');
        var toggles = card.querySelectorAll('[data-edit-toggle]');
        var execute = card.querySelector('[data-execute]');

        function setEdit(open) {
            if (!panel) { return; }
            panel.classList.toggle('is-open', open);
            card.querySelectorAll('[data-edit-toggle][aria-expanded]').forEach(function (t) {
                t.setAttribute('aria-expanded', open ? 'true' : 'false');
            });
            if (open) {
                var first = panel.querySelector('input, textarea');
                if (first) { first.focus(); }
                panel.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
            }
        }
        toggles.forEach(function (t) {
            t.addEventListener('click', function () { setEdit(!panel.classList.contains('is-open')); });
        });

        // one click per action: lock the card while the request is in flight
        card.querySelectorAll('[data-confirm-form]').forEach(function (f) {
            f.addEventListener('submit', function (e) {
                if (card.classList.contains('is-busy')) { e.preventDefault(); return; }
                card.classList.add('is-busy');
            });
        });

        card.addEventListener('keydown', function (e) {
            if (e.key === 'Escape' && panel && panel.classList.contains('is-open')) { setEdit(false); }
        });
        document.addEventListener('keydown', function (e) {
            var typing = /^(INPUT|TEXTAREA|SELECT)$/.test((e.target.tagName || ''));
            if (e.key === 'Enter' && (e.metaKey || e.ctrlKey) && execute && !(typing && panel && panel.contains(e.target))) {
                e.preventDefault();
                execute.form.requestSubmit();
            }
        });

        // approval-window countdown (seconds left are computed by the server, so clock skew does not matter)
        var timer = card.querySelector('[data-timer]');
        var left = parseInt(card.getAttribute('data-remaining'), 10);
        if (timer && !isNaN(left)) {
            var total = parseInt(card.getAttribute('data-window'), 10) || 60;
            var bar = timer.querySelector('[data-timer-bar]');
            var text = timer.querySelector('[data-timer-text]');
            timer.hidden = false;
            var tick = function () {
                bar.style.width = Math.max(0, Math.min(100, (left / total) * 100)) + '%';
                timer.classList.toggle('is-low', left > 0 && left <= 15);
                timer.classList.toggle('is-expired', left <= 0);
                text.textContent = left > 0
                    ? 'Approval valid for ' + left + ' s'
                    : 'Approval expired. Execute will validate the command again and ask you to confirm once more.';
                if (left > 0) { left -= 1; setTimeout(tick, 1000); }
            };
            tick();
        }
    });

    // ------------------------------------------------------------ composer
    var form = document.querySelector('[data-recon-form]');
    if (!form) { return; }

    var input = form.querySelector('[data-composer-input]');
    var count = form.querySelector('[data-count]');
    var button = form.querySelector('button[type="submit"]');
    var max = parseInt(input.getAttribute('maxlength'), 10) || 1000;
    var submitted = false;

    function grow() {
        input.style.height = 'auto';
        input.style.height = Math.min(input.scrollHeight, 220) + 'px';
        if (count) {
            var n = input.value.length;
            count.textContent = n > 0 ? n + '/' + max : '';
        }
    }
    input.addEventListener('input', grow);
    grow();

    // Enter sends, Shift+Enter inserts a newline (IME composition is respected).
    input.addEventListener('keydown', function (e) {
        if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
            e.preventDefault();
            if (typeof form.requestSubmit === 'function') {
                form.requestSubmit();
            } else if (form.reportValidity()) {
                form.submit();
            }
        }
    });

    function el(tag, cls, text) {
        var node = document.createElement(tag);
        if (cls) { node.className = cls; }
        if (text !== undefined) { node.textContent = text; } // never innerHTML with user text
        return node;
    }

    // Leave the start screen: the composer box glides from the centre to the bottom and
    // widens, instead of jumping. Cosmetic only; the submit is never delayed.
    function leaveStartScreen(home) {
        var box = form.querySelector('.composer-box');
        var still = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
        var from = box && box.getBoundingClientRect();
        home.classList.remove('is-home');
        if (!box || still || typeof box.animate !== 'function') { return; }

        var to = box.getBoundingClientRect();
        var left = Math.max(0, from.left - to.left);
        var right = Math.max(0, to.right - from.right);
        box.animate([
            { transform: 'translateY(' + (from.top - to.top) + 'px)', clipPath: 'inset(0 ' + right + 'px 0 ' + left + 'px)' },
            { transform: 'translateY(0)', clipPath: 'inset(0 0 0 0)' }
        ], { duration: 320, easing: 'cubic-bezier(0.2, 0.7, 0.2, 1)' });
    }

    // Pending state: show the new request immediately while the local LLM
    // and the Scope Enforcer work (~20 s). The real result arrives via the
    // normal POST -> redirect -> GET /recon/{id}.
    form.addEventListener('submit', function (e) {
        if (submitted) { e.preventDefault(); return; }
        submitted = true;
        input.readOnly = true; // readOnly (not disabled) so the value is still submitted
        if (button) { button.disabled = true; }
        form.classList.add('is-loading');

        var thread = document.querySelector('[data-thread]');
        if (!thread) { return; }

        var user = el('article', 'msg msg-user is-pending');
        var meta = el('div', 'msg-meta');
        meta.appendChild(el('span', 'msg-who', 'You'));
        user.appendChild(meta);
        user.appendChild(el('div', 'msg-body', input.value));

        var bot = el('article', 'msg msg-assistant');
        var botMeta = el('div', 'msg-meta');
        botMeta.appendChild(el('span', 'msg-avatar', 'S'));
        botMeta.appendChild(el('span', 'msg-who', 'ShellSeek'));
        bot.appendChild(botMeta);
        var thinking = el('div', 'thinking');
        thinking.setAttribute('role', 'status');
        var dots = el('span', 'thinking-dots');
        dots.appendChild(el('i'));
        dots.appendChild(el('i'));
        dots.appendChild(el('i'));
        thinking.appendChild(dots);
        var label = el('span', '', 'Generating the command with the local LLM, then checking it with the Scope Enforcer… (~20 s)');
        thinking.appendChild(label);
        bot.appendChild(thinking);

        thread.replaceChildren(user, bot); // a submit is always a new request

        var home = document.querySelector('[data-home]');
        if (home) { leaveStartScreen(home); }

        var heading = document.querySelector('.chat-head h1');
        if (heading) { heading.textContent = 'Recon Workspace'; }
    });
})();

/* Policy upload: drag and drop onto the file input (JSON only; the Scope Enforcer checks the content). */
(function () {
    var zone = document.getElementById('policy-drop');
    var input = document.getElementById('policy');
    if (!zone || !input) { return; }
    var label = document.getElementById('policy-drop-text');
    var error = document.getElementById('policy-type-error');

    function show(file) {
        var ok = !file || /\.json$/i.test(file.name);
        if (error) { error.hidden = ok; }
        if (!ok) { input.value = ''; }
        if (label) { label.textContent = ok && file ? file.name : 'Drag a .json policy file here, or choose one below.'; }
    }
    ['dragenter', 'dragover'].forEach(function (n) {
        zone.addEventListener(n, function (e) { e.preventDefault(); zone.classList.add('is-over'); });
    });
    ['dragleave', 'drop'].forEach(function (n) {
        zone.addEventListener(n, function (e) { e.preventDefault(); zone.classList.remove('is-over'); });
    });
    zone.addEventListener('drop', function (e) {
        var f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
        if (!f) { return; }
        if (/\.json$/i.test(f.name)) { input.files = e.dataTransfer.files; }
        show(f);
    });
    input.addEventListener('change', function () { show(input.files && input.files[0]); });
})();
