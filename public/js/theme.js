// Light/dark switch. Loaded in <head> without defer so the stored choice is applied before the first paint.
// Display only: the choice stays in this browser.
(function () {
    'use strict';

    var KEY = 'shellseek.theme';
    var root = document.documentElement;

    function stored() {
        try { return window.localStorage.getItem(KEY); } catch (e) { return null; }
    }

    function apply(theme) {
        var light = theme === 'light';
        if (light) { root.setAttribute('data-theme', 'light'); } else { root.removeAttribute('data-theme'); }
        var meta = document.querySelector('meta[name="color-scheme"]');
        if (meta) { meta.setAttribute('content', light ? 'light' : 'dark'); }
        document.querySelectorAll('[data-theme-toggle]').forEach(function (button) {
            button.hidden = false;
            button.querySelector('[data-theme-label]').textContent = light ? 'Dark mode' : 'Light mode';
        });
    }

    apply(stored());

    document.addEventListener('DOMContentLoaded', function () {
        apply(stored());
        document.querySelectorAll('[data-theme-toggle]').forEach(function (button) {
            button.addEventListener('click', function () {
                var next = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
                try { window.localStorage.setItem(KEY, next); } catch (e) { /* storage blocked: this page only */ }
                apply(next);
            });
        });
    });
})();
