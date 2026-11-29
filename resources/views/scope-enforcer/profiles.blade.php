@extends('layouts.app')

@section('title', 'Scope Enforcer')
@section('subtitle', 'Read-only · policy profiles and versions')

@section('content')
    @include('scope-enforcer._nav', ['active' => 'profiles'])

    @php $isAdmin = auth()->user()->isAdmin(); @endphp
    <div class="row" style="margin-bottom:14px" id="profile-links">
        <a class="btn btn-ghost btn-sm" href="{{ route('scope-enforcer.profiles.audit') }}">Audit trail</a>
        <a class="btn btn-ghost btn-sm" href="{{ route('scope-enforcer.profiles.guide') }}">Guide</a>
        @if ($isAdmin)<a class="btn btn-ghost btn-sm" href="{{ route('scope-enforcer.profiles.compare') }}" id="compare-link">Compare versions…</a>@endif
        @if ($isAdmin)<a class="btn btn-sm" href="{{ route('scope-enforcer.profiles.upload') }}" id="upload-link">Upload a version…</a>@endif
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
            <div class="card-body">
                <dl class="kv">
                    <dt>Profile</dt><dd id="active-profile" class="mono">{{ $pointer['profile_id'] }}</dd>
                    <dt>Version</dt><dd id="active-version" class="mono">{{ $pointer['version'] }}</dd>
                    <dt>SHA-256</dt><dd class="mono">{{ substr($pointer['sha256'], 0, 16) }}…</dd>
                    <dt>Activated</dt><dd>{{ $pointer['activated_at'] ?? '—' }} by <span class="mono">{{ $pointer['activated_by'] ?? '—' }}</span></dd>
                    <dt>Reason</dt><dd>{{ $pointer['reason'] ?? '—' }}</dd>
                    <dt>Running service</dt><dd id="runtime-state">{{ $runtime['state'] }}@if (! $runtimeDiffers) · same as the pointer @endif</dd>
                </dl>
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
                    <thead><tr><th>Profile</th><th>Version</th><th>State</th><th>Ever active</th><th>Created</th><th>By</th><th>SHA-256</th><th>Size</th><th>Actions</th></tr></thead>
                    <tbody>
                    @foreach ($byProfile as $profile => $versions)
                        @foreach ($versions as $v)
                            <tr>
                                <td class="mono">{{ $profile }}</td>
                                <td class="mono">{{ $v['version'] }}</td>
                                <td>@if ($v['state'] === 'active')<span class="badge badge-allow">ACTIVE</span>@else<span class="badge badge-neutral">{{ strtoupper($v['state']) }}</span>@endif</td>
                                <td>{{ $v['ever_active'] ? 'yes' : 'no' }}</td>
                                <td>{{ $v['created_at'] ?? '—' }}</td>
                                <td class="mono">{{ $v['created_by'] ?? '—' }}</td>
                                <td class="mono">{{ substr($v['sha256'], 0, 12) }}…</td>
                                <td>{{ $v['size'] !== null ? number_format($v['size'] / 1024, 0).' KB' : '—' }}</td>
                                <td>
                                    <div class="row">
                                        <a class="btn btn-ghost btn-sm" href="{{ route('scope-enforcer.profiles.show', [$profile, $v['version']]) }}">View</a>
                                        @if ($isAdmin && ! in_array($v['state'], ['trashed'], true))
                                            @if ($v['state'] !== 'active')<a class="btn btn-ghost btn-sm" href="{{ route('scope-enforcer.profiles.activate.form', [$profile, $v['version']]) }}">Activate…</a>@endif
                                            <a class="btn btn-ghost btn-sm" href="{{ route('scope-enforcer.profiles.evaluate.form', [$profile, $v['version']]) }}">Dry run</a>
                                            @if ($v['state'] !== 'active' && $v['state'] !== 'archived')
                                                <form method="POST" action="{{ route('scope-enforcer.profiles.archive', [$profile, $v['version']]) }}" data-confirm="Archive {{ $profile }} {{ $v['version'] }}? It stays stored and in the audit trail.">
                                                    @csrf<button class="btn btn-ghost btn-sm" type="submit">Archive</button>
                                                </form>
                                            @endif
                                            @if ($v['state'] !== 'active' && ! $v['ever_active'])
                                                <form method="POST" action="{{ route('scope-enforcer.profiles.trash', [$profile, $v['version']]) }}" data-confirm="Delete {{ $profile }} {{ $v['version'] }}? This is a soft delete of a version that was never active; the audit trail keeps its history.">
                                                    @csrf @method('DELETE')<button class="btn btn-ghost btn-sm btn-danger" type="submit">Delete</button>
                                                </form>
                                            @endif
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

    <p class="muted" style="margin-top:14px">
        @if ($isAdmin)
            You are an admin: you can upload, activate, archive and delete versions. The Scope Enforcer checks every file (schema, ceiling,
            hash) and records every change; the ceiling can only be changed on its host. Activating a version applies to every account.
        @else
            This page only reads. Only an admin account can upload, activate, archive or delete a version.
        @endif
        The chat and the validation requests have no profile choice: the active profile is the one an admin activated.
    </p>
@endsection
