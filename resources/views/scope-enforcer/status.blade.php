@extends('layouts.app')

@section('title', 'Scope Enforcer')
@section('subtitle', 'Read-only · checked '.date('H:i:s', $status->checkedAt).' (cached up to 15 s)')

@section('actions')
    <a class="btn btn-ghost" href="{{ route('scope-enforcer.status', ['refresh' => 1]) }}">Refresh</a>
@endsection

@section('content')
    @include('scope-enforcer._nav', ['active' => 'status'])
    @php $se = $status->scopeEnforcer; @endphp

    <div class="alert tone-{{ $se->healthy ? 'ok' : 'deny' }}" role="status">
        <span class="alert-icon">{{ $se->healthy ? '✓' : '!' }}</span>
        <div>
            <strong>Fail-closed mode: always on</strong>
            @if ($se->healthy)
                The Scope Enforcer answers. Every command is still checked by it before anything can run.
            @else
                The Scope Enforcer cannot be reached, so every request is treated as DENY and nothing is executed.
            @endif
        </div>
    </div>

    <div class="grid grid-2">
        <section class="card">
            <div class="card-head"><h2>Scope Enforcer (VM 2)</h2><span class="dot {{ $se->healthy ? 'ok' : 'deny' }}"></span></div>
            <div class="card-body">
                <dl class="kv">
                    <dt>State</dt><dd id="se-state">{{ $se->healthy ? 'Healthy' : ($se->reachable ? 'Unhealthy' : 'Unreachable') }}</dd>
                    <dt>Host</dt><dd class="mono">{{ $host ?? '—' }}</dd>
                    <dt>Reported status</dt><dd class="mono">{{ $se->status ?? '—' }}</dd>
                    <dt>Latency</dt><dd>{{ $se->latencyMs !== null ? $se->latencyMs.' ms' : '—' }}</dd>
                    <dt>Fail-closed</dt><dd>Always on (treated as DENY when unreachable)</dd>
                </dl>
                <p class="muted" style="margin-bottom:0">{{ $se->message }}</p>
            </div>
        </section>

        <section class="card">
            <div class="card-head"><h2>Policy and validations</h2></div>
            <div class="card-body">
                <dl class="kv">
                    <dt>Active profile</dt>
                    <dd id="official-profile">@if ($official->isOk())<span class="mono">{{ $official->data['pointer']['profile_id'] }}</span> {{ $official->data['pointer']['version'] }} <span class="faint">(official, from the Scope Enforcer)</span>@else<span class="faint">not available</span>@endif</dd>
                    <dt>Last version seen</dt>
                    <dd id="policy-version" class="mono">{{ $policyVersion ?? 'none yet' }}</dd>
                    <dt>Last profile seen</dt>
                    <dd id="profile-id" class="mono">{{ $profileId ?? ($policyVersion ? 'not available' : 'none yet') }}@if ($policySha256) <span class="faint">sha256 {{ substr($policySha256, 0, 12) }}…</span>@endif</dd>
                    <dt>Last validation</dt>
                    <dd id="last-validation">{{ $lastValidation ? $lastValidation->format('Y-m-d H:i:s') : 'none yet' }}</dd>
                    <dt>Execution switch</dt>
                    <dd id="switch-state">{{ $status->executionEnabled ? 'Active' : 'Inactive' }}</dd>
                </dl>
                <p class="muted" style="margin-bottom:0">
                    "Last version seen" and "Last profile seen" come from your most recent validation result. They are not an official
                    statement of the active policy: the health check only reports <span class="mono">ok</span>.
                    The policy itself is owned by the Scope Enforcer and cannot be changed from this application.
                </p>
            </div>
        </section>
    </div>
@endsection
