@extends('layouts.app')

@section('title', 'Scope Enforcer')
@section('subtitle', 'The rule sets the Scope Enforcer can use')

@section('content')
    @include('scope-enforcer._nav', ['active' => 'profiles'])

    @php $isAdmin = auth()->user()->isAdmin(); @endphp
    <p class="muted">A <strong>profile</strong> is a set of rules that decides ALLOW, WARNING or DENY. Only one is active, and it applies to every account.</p>

    <div class="row link-bar" id="profile-links">
        @if ($isAdmin)<a class="btn btn-sm" href="{{ route('scope-enforcer.profiles.upload') }}" id="upload-link">Upload a version…</a>@endif
        <span class="spacer"></span>
        <a href="{{ route('scope-enforcer.profiles.audit') }}">Audit trail</a>
        <a href="{{ route('scope-enforcer.profiles.guide') }}">Guide</a>
        @if ($isAdmin)<a href="{{ route('scope-enforcer.profiles.compare') }}" id="compare-link">Compare versions</a>@endif
    </div>

    @if (! $active->isOk())
        <div class="alert tone-warn" role="status" id="profiles-unavailable">
            <span class="alert-icon">!</span>
            <div>
                <strong>The official active profile is not available.</strong>
                {{ $active->message }} This page is informational only: every command is still checked by the Scope Enforcer, and when it
                cannot be reached the result is DENY.
            </div>
        </div>
    @else
        @php $pointer = $active->data['pointer']; $runtime = $active->data['runtime']; @endphp

        @if ($runtimeDiffers)
            <div class="alert tone-deny" role="alert" id="runtime-differs">
                <span class="alert-icon">!</span>
                <div>
                    <strong>The running service did not load the active pointer.</strong>
                    The pointer says <span class="mono">{{ $pointer['profile_id'] }}</span> {{ $pointer['version'] }}, the service reports
                    <span class="mono">{{ $runtime['profile_id'] }}</span> {{ $runtime['version'] }} (state {{ $runtime['state'] }}).
                </div>
            </div>
        @endif
        @if ($differsFromLastSeen)
            <div class="alert tone-warn" role="status" id="differs-from-last-seen">
                <span class="alert-icon">!</span>
                <div>
                    <strong>Your last validation was decided under a different policy.</strong>
                    It reported <span class="mono">{{ $lastSeen->profile_id }}</span>@if ($lastSeen->policy_version) (version {{ $lastSeen->policy_version }})@endif,
                    but the official active profile is <span class="mono">{{ $pointer['profile_id'] }}</span> {{ $pointer['version'] }}.
                    The next validation will use the active one.
                </div>
            </div>
        @endif

        <section class="card" style="margin-bottom:14px">
            <div class="card-head"><h2>Active profile (official)</h2><span class="dot {{ ($runtime['state'] ?? '') === 'ok' && ! $runtimeDiffers ? 'ok' : 'warn' }}"></span></div>
            <div class="card-body stack">
                <div class="lead"><span id="active-profile" class="mono">{{ $pointer['profile_id'] }}</span> <span id="active-version" class="mono">{{ $pointer['version'] }}</span></div>
                <details class="more">
                    <summary>Details</summary>
                    <dl class="kv">
                        <dt>SHA-256</dt><dd class="mono">{{ substr($pointer['sha256'], 0, 16) }}…</dd>
                        <dt>Activated</dt><dd>{{ $pointer['activated_at'] ?? '—' }} by <span class="mono">{{ $pointer['activated_by'] ?? '—' }}</span></dd>
                        <dt>Reason</dt><dd>{{ $pointer['reason'] ?? '—' }}</dd>
                        <dt>Running service</dt><dd id="runtime-state">{{ $runtime['state'] }}@if (! $runtimeDiffers) · same as the pointer @endif</dd>
                    </dl>
                </details>
            </div>
        </section>
    @endif

    <section class="card">
        <div class="card-head"><h2>Versions</h2><span class="hint">{{ $policies->isOk() ? count($policies->data['versions']).' stored' : 'not available' }}</span></div>
        @if (! $policies->isOk())
            <div class="empty">{{ $policies->message }}</div>
        @elseif ($byProfile === [])
            <div class="empty">No versions are stored.</div>
        @else
            <div class="table-wrap">
                <table id="profile-versions">
                    <thead><tr><th>Profile</th><th>Version</th><th>State</th><th>Actions</th></tr></thead>
                    <tbody>
                    @foreach ($byProfile as $profile => $versions)
                        @foreach ($versions as $v)
                            <tr>
                                <td class="mono">{{ $profile }}</td>
                                <td class="mono">{{ $v['version'] }}</td>
                                <td>@if ($v['state'] === 'active')<span class="badge badge-allow">ACTIVE</span>@else<span class="badge badge-neutral">{{ strtoupper($v['state']) }}</span>@endif</td>
                                <td>
                                    <div class="row">
                                        <a class="btn btn-ghost btn-sm" href="{{ route('scope-enforcer.profiles.show', [$profile, $v['version']]) }}">View</a>
                                        @if ($isAdmin && ! in_array($v['state'], ['active', 'trashed'], true))
                                            <a class="btn btn-ghost btn-sm" href="{{ route('scope-enforcer.profiles.activate.form', [$profile, $v['version']]) }}">Activate…</a>
                                        @endif
                                    </div>
                                </td>
                            </tr>
                        @endforeach
                    @endforeach
                    </tbody>
                </table>
            </div>
        @endif
    </section>

    @if ($active->isOk())
        @include('scope-enforcer._tool-summary', ['summary' => $activeTools ?? null])
    @endif

    <p class="muted">
        @if ($isAdmin)
            You are an admin. Open a version with <strong>View</strong> to dry run, archive or delete it. The Scope Enforcer checks every file and records every change.
        @else
            This page only reads. Only an admin account can upload, activate, archive or delete a version.
        @endif
    </p>
@endsection
