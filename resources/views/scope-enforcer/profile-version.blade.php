@extends('layouts.app')

@section('title', 'Scope Enforcer')
@section('subtitle', 'One stored version of the rules')

@section('content')
    @include('scope-enforcer._nav', ['active' => 'profiles'])

    <p><a class="btn btn-ghost btn-sm" href="{{ route('scope-enforcer.profiles') }}">← Profiles</a></p>

    @if (! $detail->isOk())
        <div class="alert tone-warn" role="status" id="version-unavailable">
            <span class="alert-icon">!</span>
            <div><strong>This version cannot be shown.</strong> {{ $detail->message }}</div>
        </div>
    @else
        @php $d = $detail->data; $cov = $d['coverage']; @endphp
        <section class="card" style="margin-bottom:14px">
            <div class="card-head"><h2><span class="mono">{{ $d['profile_id'] }}</span> {{ $d['version'] }}</h2>
                @if ($d['state'] === 'active')<span class="badge badge-allow">ACTIVE</span>@else<span class="badge badge-neutral">{{ strtoupper($d['state']) }}</span>@endif</div>
            <div class="card-body stack">
                <dl class="kv">
                    <dt>Description</dt><dd>{{ $d['description'] ?? '—' }}</dd>
                    <dt>Allowed targets</dt><dd class="mono">@forelse ($d['allowed_targets'] as $t){{ $t }}@if (! $loop->last), @endif @empty — @endforelse</dd>
                    <dt>Ceiling</dt><dd id="ceiling-state">{{ $d['ceiling_ok'] ? 'within the ceiling' : 'NOT within the ceiling' }} <span class="faint">(the fixed maximum no profile may exceed)</span></dd>
                </dl>
                <details class="more">
                    <summary>Details</summary>
                    <dl class="kv">
                        <dt>SHA-256</dt><dd class="mono">{{ $d['sha256'] }}</dd>
                        <dt>Created</dt><dd>{{ $d['created_at'] ?? '—' }} by <span class="mono">{{ $d['created_by'] ?? '—' }}</span></dd>
                        <dt>Ever active</dt><dd>{{ $d['ever_active'] ? 'yes' : 'no' }}</dd>
                        <dt>Size</dt><dd>{{ $d['size'] !== null ? number_format($d['size'] / 1024, 0).' KB' : '—' }}</dd>
                        <dt>Policy version</dt><dd class="mono">{{ $d['policy_version'] ?? '—' }}</dd>
                    </dl>
                </details>
            </div>
        </section>

        @include('scope-enforcer._tool-summary', ['summary' => $toolSummary] + (auth()->user()->isAdmin() && $d['state'] !== 'trashed' ? ['installRoute' => route('scope-enforcer.profiles.install-tools', [$d['profile_id'], $d['version']])] : []))

        @if (auth()->user()->isAdmin() && $d['state'] !== 'trashed')
            @php $key = [$d['profile_id'], $d['version']]; @endphp
            <section class="card" style="margin-bottom:14px">
                <div class="card-head"><h2>What you can do</h2></div>
                <ul class="actions">
                    @if ($d['state'] !== 'active')
                        <li><a class="btn btn-sm" href="{{ route('scope-enforcer.profiles.activate.form', $key) }}">Activate…</a><span>Use this version for every check from now on.</span></li>
                    @endif
                    <li><a class="btn btn-ghost btn-sm" href="{{ route('scope-enforcer.profiles.evaluate.form', $key) }}">Dry run…</a><span>Test one command against this version. Nothing is executed.</span></li>
                    <li><a class="btn btn-ghost btn-sm" href="{{ route('scope-enforcer.profiles.derive.form', $key) }}" id="derive-link">Make a stricter copy…</a><span>Create a new, inactive version with tighter limits.</span></li>
                    <li><a class="btn btn-ghost btn-sm" href="{{ route('scope-enforcer.profiles.compare', ['a' => $d['profile_id'].':'.$d['version']]) }}">Compare…</a><span>See what differs from another version.</span></li>
                    @if ($d['state'] !== 'active' && $d['state'] !== 'archived')
                        <li>
                            <form method="POST" action="{{ route('scope-enforcer.profiles.archive', $key) }}" data-confirm="Archive {{ $d['profile_id'] }} {{ $d['version'] }}? It stays stored and in the audit trail.">
                                @csrf<button class="btn btn-ghost btn-sm" type="submit">Archive</button>
                            </form>
                            <span>Put it away. It stays stored.</span>
                        </li>
                    @endif
                    @if ($d['state'] !== 'active' && ! $d['ever_active'])
                        <li>
                            <form method="POST" action="{{ route('scope-enforcer.profiles.trash', $key) }}" data-confirm="Delete {{ $d['profile_id'] }} {{ $d['version'] }}? This is a soft delete of a version that was never active; the audit trail keeps its history.">
                                @csrf @method('DELETE')<button class="btn btn-ghost btn-sm btn-danger" type="submit">Delete</button>
                            </form>
                            <span>Remove a version that was never active.</span>
                        </li>
                    @endif
                </ul>
            </section>
        @endif

        <section class="card" style="margin-bottom:14px">
            <div class="card-head"><h2>Where the rules come from</h2><span class="hint">display only: these labels never influence a decision</span></div>
            <div class="card-body">
                <dl class="kv">
                    <dt>Rules</dt><dd>{{ $cov['rules_total'] ?? '—' }} · {{ $cov['rules_with_verified_source'] ?? '—' }} with a verified source ({{ $cov['verified_percent'] ?? '—' }}%)</dd>
                    <dt>Verified decision source</dt><dd id="decision-source">{{ $cov['verified_decision_percent'] ?? '—' }}% of the rules have a verified source for the DECISION itself</dd>
                    <dt>Sources by type</dt><dd class="mono">@forelse ($cov['sources_by_type'] as $type => $n){{ $type }}: {{ $n }}@if (! $loop->last) · @endif @empty — @endforelse</dd>
                </dl>
                <p class="muted" style="margin-bottom:0">A rule without a verified source is labelled as a design decision. That label says where a rule came from, not that it is correct.</p>
            </div>
        </section>

        <section class="card">
            <div class="card-head"><h2>Tools</h2><span class="hint">{{ count($d['tools']) }} tools · {{ count($d['explicit_deny_tools']) }} explicitly denied</span></div>
            <div class="table-wrap">
                <table id="version-tools">
                    <thead><tr><th>Tool</th><th>Kind</th><th>Flags</th></tr></thead>
                    <tbody>@foreach ($d['tools'] as $t)<tr><td class="mono">{{ $t['name'] }}</td><td>{{ $t['kind'] ?? '—' }}</td><td>{{ $t['flags'] }}</td></tr>@endforeach</tbody>
                </table>
            </div>
            @if ($d['explicit_deny_tools'] !== [])<p class="muted" style="padding:0 16px 12px">Explicitly denied: <span class="mono">{{ implode(', ', $d['explicit_deny_tools']) }}</span></p>@endif
        </section>
    @endif
@endsection
