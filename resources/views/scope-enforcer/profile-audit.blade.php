@extends('layouts.app')

@section('title', 'Scope Enforcer')
@section('subtitle', 'Read-only · policy audit trail')

@section('content')
    @include('scope-enforcer._nav', ['active' => 'profiles'])

    <p><a class="btn btn-ghost btn-sm" href="{{ route('scope-enforcer.profiles') }}">← Profiles</a></p>

    <section class="card" style="margin-bottom:14px">
        <div class="card-head"><h2>Scope Enforcer audit trail</h2><span class="hint">newest first · written by the Scope Enforcer, append-only</span></div>
        @if (! $audit->isOk())
            <div class="empty">{{ $audit->message }}</div>
        @elseif ($audit->data['entries'] === [])
            <div class="empty">No entries.</div>
        @else
            <div class="table-wrap">
                <table id="audit-trail">
                    <thead><tr><th>#</th><th>Time</th><th>Action</th><th>Result</th><th>Profile</th><th>Version</th><th>SHA-256</th><th>Detail</th></tr></thead>
                    <tbody>
                    @foreach ($audit->data['entries'] as $e)
                        <tr>
                            <td>{{ $e['seq'] }}</td><td>{{ $e['ts'] ?? '—' }}</td><td class="mono">{{ $e['action'] ?? '—' }}</td><td>{{ $e['result'] ?? '—' }}</td>
                            <td class="mono">{{ $e['profile_id'] ?? '—' }}</td><td class="mono">{{ $e['version'] ?? '—' }}</td>
                            <td class="mono">{{ $e['sha256'] ? substr($e['sha256'], 0, 10).'…' : '—' }}</td>
                            <td>{{ $e['reason'] ?? $e['code'] ?? '' }}</td>
                        </tr>
                    @endforeach
                    </tbody>
                </table>
            </div>
            @if ($audit->data['next_before'] !== null)
                <p style="padding:0 16px 12px"><a class="btn btn-ghost btn-sm" href="{{ route('scope-enforcer.profiles.audit', ['before' => $audit->data['next_before']]) }}">Older entries →</a></p>
            @endif
        @endif
    </section>

    @if ($isAdmin)
        <section class="card">
            <div class="card-head"><h2>Admin actions on this application</h2><span class="hint">which local admin acted; the Scope Enforcer only sees the label laravel-admin</span></div>
            @if ($local->isEmpty())
                <div class="empty">No admin action yet.</div>
            @else
                <div class="table-wrap">
                    <table id="local-actions">
                        <thead><tr><th>Time</th><th>Admin</th><th>Action</th><th>Profile</th><th>Version</th><th>Result</th><th>Reason</th></tr></thead>
                        <tbody>
                        @foreach ($local as $a)
                            <tr><td>{{ $a->created_at?->format('Y-m-d H:i:s') }}</td><td class="mono">{{ $a->user?->username ?? '—' }}</td><td class="mono">{{ $a->action }}</td>
                                <td class="mono">{{ $a->profile_id ?? '—' }}</td><td class="mono">{{ $a->version ?? '—' }}</td><td>{{ $a->result }}{{ $a->code ? ' ('.$a->code.')' : '' }}</td><td>{{ $a->reason ?? '' }}</td></tr>
                        @endforeach
                        </tbody>
                    </table>
                </div>
            @endif
        </section>
    @endif
@endsection
