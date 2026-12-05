@extends('layouts.app')

@section('title', 'Scope Enforcer')
@section('subtitle', 'Is the rule checker working? · checked '.date('H:i:s', $status->checkedAt).' (cached up to 15 s)')

@section('actions')
    <a class="btn btn-ghost" href="{{ route('scope-enforcer.status', ['refresh' => 1]) }}">Refresh</a>
@endsection

@section('content')
    @include('scope-enforcer._nav', ['active' => 'status'])
    @php $se = $status->scopeEnforcer; @endphp

    <div class="alert tone-{{ $se->healthy ? 'ok' : 'deny' }}" role="status">
        <span class="alert-icon">{{ $se->healthy ? '✓' : '!' }}</span>
        <div>
            <strong>{{ $se->healthy ? 'The Scope Enforcer is online.' : 'The Scope Enforcer is not available.' }}</strong>
            @if ($se->healthy)
                Every command is checked by it before anything can run.
            @else
                It cannot be reached, so every request is treated as DENY and nothing is executed.
            @endif
            <div class="faint">Fail-closed mode: always on</div>
        </div>
    </div>

    <div class="grid grid-3">
        <section class="card">
            <div class="card-head"><h2>Rules in use</h2></div>
            <div class="card-body stack">
                <div id="official-profile" class="lead">@if ($official->isOk())<span class="mono">{{ $official->data['pointer']['profile_id'] }}</span> {{ $official->data['pointer']['version'] }} <span class="faint">(official, from the Scope Enforcer)</span>@else<span class="faint">not available</span>@endif</div>
                <p class="muted">The profile that decides ALLOW, WARNING or DENY.</p>
                <p><a href="{{ route('scope-enforcer.profiles') }}">View or change profiles →</a></p>
            </div>
        </section>

        <section class="card">
            <div class="card-head"><h2>Execution</h2><span class="dot {{ $status->executionEnabled ? 'ok' : 'warn' }}"></span></div>
            <div class="card-body stack">
                <div class="lead" id="switch-state">{{ $status->executionEnabled ? 'Active' : 'Inactive' }}</div>
                <p class="muted">{{ $status->executionEnabled ? 'A command you confirm can run if it was allowed.' : 'Commands are checked but never run.' }}</p>
            </div>
        </section>

        <section class="card">
            <div class="card-head"><h2>Your last check</h2></div>
            <div class="card-body stack">
                <div class="lead" id="last-validation">{{ $lastValidation ? $lastValidation->format('Y-m-d H:i:s') : 'none yet' }}</div>
                <p class="muted">The last time one of your commands received a result.</p>
                <p><a href="{{ route('scope-enforcer.decisions') }}">See decisions →</a></p>
            </div>
        </section>
    </div>

    <details class="section">
        <summary class="section-title">Technical details</summary>
        <div class="grid grid-2">
            <dl class="kv">
                <dt>State</dt><dd id="se-state">{{ $se->healthy ? 'Healthy' : ($se->reachable ? 'Unhealthy' : 'Unreachable') }}</dd>
                <dt>Host (VM 2)</dt><dd class="mono">{{ $host ?? '—' }}</dd>
                <dt>Reported status</dt><dd class="mono">{{ $se->status ?? '—' }}</dd>
                <dt>Latency</dt><dd>{{ $se->latencyMs !== null ? $se->latencyMs.' ms' : '—' }}</dd>
                <dt>Message</dt><dd>{{ $se->message }}</dd>
            </dl>
            <dl class="kv">
                <dt>Last version seen</dt>
                <dd id="policy-version" class="mono">{{ $policyVersion ?? 'none yet' }}</dd>
                <dt>Last profile seen</dt>
                <dd id="profile-id" class="mono">{{ $profileId ?? ($policyVersion ? 'not available' : 'none yet') }}@if ($policySha256) <span class="faint">sha256 {{ substr($policySha256, 0, 12) }}…</span>@endif</dd>
            </dl>
        </div>
        <p class="section-foot">"Last version seen" and "Last profile seen" come from your most recent validation result; they are not an official statement of the active policy.</p>
    </details>
@endsection
