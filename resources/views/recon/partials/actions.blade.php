{{-- Confirmation card for a pending action. Plain POST forms work without JS; public/js/app.js adds the countdown,
     inline Edit panel, double-submit guard and keyboard shortcuts. The JSON contract is docs/frontend-contract.md.
     The signed approval never reaches the browser. --}}
@if (isset($pending) && $pending)
    @php
        $allowed = app(\App\Services\Recon\ActionPresenter::class)->allowedActions($pending);
        $notice = ($pending->reasons ?? []) === [] && ($pending->reason_details ?? []) === [] && ($pending->checks ?? []) === []
            ? \App\Services\Recon\ActionPresenter::NO_DETAILS_NOTICE : null;
        $tone = match ($pending->decision) { 'ALLOW' => 'ok', 'WARNING' => 'warn', default => 'deny' };
        $open = $allowed !== [];
        $remaining = $pending->expires_at ? max(0, $pending->expires_at - time()) : null;
        $isLocalTool = app(\App\Services\Execution\ToolCatalog::class)->isLocal($pending->tool);
        $cmdline = trim($pending->tool.' '.implode(' ', $pending->parameters ?? []).($isLocalTool ? '' : ' '.$pending->target));
        $missing = app(\App\Services\Recon\ActionPresenter::class)->toolNotInstalled($pending);
    @endphp
    <section class="confirm tone-{{ $tone }}{{ $open ? '' : ' is-closed' }}" aria-label="Confirmation" data-confirm-card
             data-pending-id="{{ $pending->id }}" data-pending-status="{{ $pending->status }}"
             @if ($open && $remaining !== null) data-remaining="{{ $remaining }}" data-window="60" @endif>
        <header class="confirm-head">
            <span class="confirm-title">
                @if ($open && in_array('approve', $allowed, true)) Review required: continue?
                @elseif ($open && ($pending->decision === 'ALLOW' || in_array('execute', $allowed, true))) Confirm before running
                @elseif ($open) Not runnable as it stands
                @else Closed @endif
            </span>
            <span class="badge badge-{{ strtolower($pending->decision) }}">{{ $pending->decision }}</span>
            @if ($pending->risk_level)<span class="risk risk-{{ $pending->risk_level }}">risk {{ $pending->risk_level }}</span>@endif
            <span class="confirm-status">{{ $pending->status }}</span>
        </header>

        <p class="confirm-note confirm-profile" data-confirm-profile>Checked by the Scope Enforcer with profile <span class="mono">{{ $pending->profile_id ?? 'not reported' }}</span>@if ($pending->policy_version) · policy <span class="mono">{{ $pending->policy_version }}</span>@endif</p>

        <pre class="cmdline confirm-cmd"><span class="prompt" aria-hidden="true">$ </span>{{ $cmdline }}</pre>

        @if ($denyNotice = app(\App\Services\Recon\ActionPresenter::class)->denyNotice($pending))
            <p class="confirm-note" role="status" data-deny-notice><strong>{{ $denyNotice['title'] }}.</strong> {{ $denyNotice['text'] }}</p>
        @endif

        {{-- Problems stay visible; passed checks are folded so the buttons are not pushed off screen. --}}
        @if (($pending->reason_details ?? []) !== [])
            <ul class="confirm-list">
                @foreach ($pending->reason_details ?? [] as $detail)
                    <li class="is-{{ ($detail['severity'] ?? '') === 'warning' ? 'warn' : 'bad' }}"><span aria-hidden="true">{{ ($detail['severity'] ?? '') === 'warning' ? '!' : '×' }}</span> {{ \App\Support\ReasonText::for($detail) }}</li>
                @endforeach
            </ul>
        @endif
        @if (($pending->checks ?? []) !== [])
            <details class="more" data-passed-checks>
                <summary>{{ count($pending->checks) }} {{ \Illuminate\Support\Str::plural('check', count($pending->checks)) }} passed</summary>
                <ul class="confirm-list">
                    @foreach ($pending->checks as $check)
                        <li class="is-good"><span aria-hidden="true">✓</span> {{ \App\Support\ReasonText::for($check) }}</li>
                    @endforeach
                </ul>
            </details>
        @endif
        @if ($notice)<p class="muted confirm-note">{{ $notice }}</p>@endif
        @if ($missing)
            <p class="confirm-note" role="status" data-tool-not-installed>
                {{ $missing['message'] }}
                @if ($missing['install_suggestion'])<code class="mono">{{ $missing['install_suggestion'] }}</code>@endif
            </p>
        @endif

        @if ($open)
            @if ($remaining !== null)
                <div class="confirm-timer" data-timer hidden>
                    <div class="confirm-bar"><i data-timer-bar></i></div>
                    <span data-timer-text></span>
                </div>
                <noscript><p class="muted confirm-note">Approval valid until {{ date('H:i:s', $pending->expires_at) }}; after that the command is validated again and must be confirmed again.</p></noscript>
            @endif

            @if ($pending->decision === 'WARNING' && $pending->isApproved())
                <p class="confirm-note" role="status" data-approved>Approved by the Scope Enforcer. Choose Execute, Edit or Cancel.</p>
            @endif

            <div class="confirm-actions">
                @if (in_array('approve', $allowed, true))
                    <form method="POST" action="{{ route('pending.approve', $pending) }}" data-confirm-form>
                        @csrf
                        <button class="btn" type="submit" data-approve>Continue</button>
                    </form>
                @endif
                @if (in_array('install', $allowed, true))
                    <form method="POST" action="{{ route('pending.install', $pending) }}" data-confirm-form>
                        @csrf
                        <input type="hidden" name="run" value="1">
                        <button class="btn" type="submit" data-install>Install and run</button>
                    </form>
                @endif
                @if (in_array('execute', $allowed, true))
                    <form method="POST" action="{{ route('pending.execute', $pending) }}" data-confirm-form>
                        @csrf
                        <button class="btn{{ $missing ? ' btn-ghost' : '' }}" type="submit" data-execute>{{ $missing ? 'Run anyway' : 'Execute' }} @unless ($missing)<kbd>⌘↵</kbd>@endunless</button>
                    </form>
                @endif
                <button class="btn btn-ghost" type="button" data-edit-toggle aria-expanded="false" aria-controls="edit-{{ $pending->id }}">Edit</button>
                <form method="POST" action="{{ route('pending.cancel', $pending) }}" data-confirm-form>
                    @csrf
                    <button class="btn btn-ghost btn-danger" type="submit">Cancel</button>
                </form>
            </div>

            <form method="POST" action="{{ route('pending.edit', $pending) }}" class="confirm-edit" id="edit-{{ $pending->id }}" data-edit-panel data-confirm-form>
                @csrf
                <label>Target <input type="text" name="target" maxlength="253" value="{{ $pending->target }}" required spellcheck="false" autocomplete="off"></label>
                <label>Parameters <span class="faint">(one per line)</span>
                    <textarea name="parameters_text" rows="{{ max(3, count($pending->parameters ?? []) + 1) }}" spellcheck="false">{{ implode("\n", $pending->parameters ?? []) }}</textarea>
                </label>
                <p class="muted confirm-note">Tool and action cannot be changed. The edited command is checked again by the Scope Enforcer.</p>
                <div class="confirm-actions">
                    <button class="btn" type="submit">Validate edited command</button>
                    <button class="btn btn-ghost" type="button" data-edit-toggle>Close <kbd>Esc</kbd></button>
                </div>
            </form>
        @endif
    </section>
@endif
