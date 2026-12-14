{{-- Light/dark switch; hidden until public/js/theme.js runs, which also sets the label. --}}
<button type="button" @class(['theme-toggle', 'is-floating' => $floating ?? false]) data-theme-toggle hidden>
    <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zm0 16V5a7 7 0 0 1 0 14z"/></svg>
    <span data-theme-label>Light mode</span>
</button>
