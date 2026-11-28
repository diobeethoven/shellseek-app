{{-- Minimal functional controls for a pending action (plain POST forms, no JS). Aisa's UI can replace
     this partial; the JSON contract is in docs/frontend-contract.md. The authorization never reaches the browser. --}}
@if (isset($pending) && $pending)
    @php
        $allowed = app(\App\Services\Recon\ActionPresenter::class)->allowedActions($pending);
        $notice = ($pending->reasons ?? []) === [] && ($pending->reason_details ?? []) === [] && ($pending->checks ?? []) === []
            ? \App\Services\Recon\ActionPresenter::NO_DETAILS_NOTICE : null;
    @endphp
    <section class="pending-action" aria-label="Confirmation" data-pending-id="{{ $pending->id }}" data-pending-status="{{ $pending->status }}">
        <h3>{{ $pending->decision }}@if ($pending->risk_level) · risk {{ $pending->risk_level }}@endif · {{ $pending->status }}</h3>

        @foreach ($pending->reason_details ?? [] as $detail)
            <p class="reason">{{ $detail['severity'] ?? 'reason' }}: {{ $detail['message'] ?? $detail['code'] ?? '' }}</p>
        @endforeach
        @foreach ($pending->checks ?? [] as $check)
            <p class="check">passed: {{ $check['message'] ?? $check['code'] ?? '' }}</p>
        @endforeach
        @if ($notice)<p class="muted">{{ $notice }}</p>@endif

        @if ($allowed !== [])
            @if ($pending->expires_at)<p class="muted">Authorization expires at {{ date('H:i:s', $pending->expires_at) }}; after that it is validated again and must be confirmed again.</p>@endif

            @if (in_array('execute', $allowed, true))
                <form method="POST" action="{{ route('pending.execute', $pending) }}" class="inline-form">
                    @csrf
                    <button class="btn btn-sm" type="submit">Execute</button>
                </form>
            @endif

            <details>
                <summary>Edit</summary>
                <form method="POST" action="{{ route('pending.edit', $pending) }}">
                    @csrf
                    <label>Target <input type="text" name="target" maxlength="253" value="{{ $pending->target }}" required></label>
                    <label>Parameters (one per line)
                        <textarea name="parameters_text" rows="4">{{ implode("\n", $pending->parameters ?? []) }}</textarea>
                    </label>
                    <p class="muted">tool and action cannot be changed. The edited command is validated again by the Scope Enforcer.</p>
                    <button class="btn btn-ghost btn-sm" type="submit">Validate edited command</button>
                </form>
            </details>

            <form method="POST" action="{{ route('pending.cancel', $pending) }}" class="inline-form">
                @csrf
                <button class="btn btn-ghost btn-sm" type="submit">Cancel</button>
            </form>
        @endif
    </section>
@endif
