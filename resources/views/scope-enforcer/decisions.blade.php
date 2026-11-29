@extends('layouts.app')

@section('title', 'Scope Enforcer')
@section('subtitle', 'Read-only · decisions on your own requests (archived entries excluded)')

@section('content')
    @include('scope-enforcer._nav', ['active' => 'decisions'])

    <section class="card">
        <div class="card-head"><h2>Decisions over time</h2><span class="hint">same scope as the Dashboard</span></div>
        <div class="table-wrap">
            <table id="decision-windows">
                <thead>
                    <tr>
                        <th>Period</th>
                        <th><span class="badge badge-allow">ALLOW</span></th>
                        <th><span class="badge badge-warning">WARNING</span></th>
                        <th><span class="badge badge-deny">DENY</span></th>
                        <th title="No decision: the request failed before it reached the Scope Enforcer">No decision</th>
                        <th>Total</th>
                    </tr>
                </thead>
                <tbody>
                @foreach (['24h' => 'Last 24 hours', '7d' => 'Last 7 days', 'all' => 'All'] as $key => $label)
                    @php $w = $summary['windows'][$key]; @endphp
                    <tr data-window="{{ $key }}">
                        <td>{{ $label }}</td>
                        <td>{{ $w['ALLOW'] }}</td>
                        <td>{{ $w['WARNING'] }}</td>
                        <td>{{ $w['DENY'] }}</td>
                        <td>{{ $w['none'] }}</td>
                        <td>{{ $w['total'] }}</td>
                    </tr>
                @endforeach
                </tbody>
            </table>
        </div>
    </section>

    <section class="card" style="margin-top:14px">
        <div class="card-head"><h2>By policy profile</h2><span class="hint">profile reported by the Scope Enforcer, all time</span></div>
        @if ($summary['profiles'] === [])
            <div class="empty">No requests yet.</div>
        @else
            <div class="table-wrap">
                <table id="decision-profiles">
                    <thead><tr><th>Profile</th><th>ALLOW</th><th>WARNING</th><th>DENY</th><th>No decision</th><th>Total</th></tr></thead>
                    <tbody>
                    @foreach ($summary['profiles'] as $row)
                        <tr>
                            <td class="mono">{{ \Illuminate\Support\Str::limit($row['profile'] ?? 'not available', 64) }}</td>
                            <td>{{ $row['ALLOW'] }}</td>
                            <td>{{ $row['WARNING'] }}</td>
                            <td>{{ $row['DENY'] }}</td>
                            <td>{{ $row['none'] }}</td>
                            <td>{{ $row['total'] }}</td>
                        </tr>
                    @endforeach
                    </tbody>
                </table>
            </div>
            <p class="muted" style="padding:0 16px 12px">"not available" covers older entries and requests that never reached the Scope Enforcer.</p>
        @endif
    </section>

    <div class="grid grid-2" style="margin-top:14px">
        <section class="card">
            <div class="card-head"><h2>By tool</h2><span class="hint">all time, most used first</span></div>
            @if ($summary['tools'] === [])
                <div class="empty">No requests with a tool yet.</div>
            @else
                <div class="table-wrap">
                    <table id="decision-tools">
                        <thead><tr><th>Tool</th><th>ALLOW</th><th>WARNING</th><th>DENY</th><th>No decision</th><th>Total</th></tr></thead>
                        <tbody>
                        @foreach ($summary['tools'] as $row)
                            <tr>
                                <td class="mono">{{ \Illuminate\Support\Str::limit($row['tool'], 64) }}</td>
                                <td>{{ $row['ALLOW'] }}</td>
                                <td>{{ $row['WARNING'] }}</td>
                                <td>{{ $row['DENY'] }}</td>
                                <td>{{ $row['none'] }}</td>
                                <td>{{ $row['total'] }}</td>
                            </tr>
                        @endforeach
                        </tbody>
                    </table>
                </div>
                @if ($summary['tools_hidden'] > 0)
                    <p class="muted" style="padding:0 16px 12px">{{ $summary['tools_hidden'] }} more tool(s) not shown.</p>
                @endif
            @endif
        </section>

        <section class="card">
            <div class="card-head"><h2>Most common reasons</h2><span class="hint">WARNING and DENY, top {{ \App\Services\History\DecisionSummary::TOP_REASONS }}</span></div>
            @if ($summary['reasons'] === null)
                <div class="empty">Not available.</div>
            @elseif ($summary['reasons'] === [])
                <div class="empty">No reasons recorded yet.</div>
            @else
                <div class="table-wrap">
                    <table id="decision-reasons">
                        <thead><tr><th>Reason (as sent by the Scope Enforcer)</th><th>Count</th></tr></thead>
                        <tbody>
                        @foreach ($summary['reasons'] as $row)
                            <tr>
                                <td>{{ \Illuminate\Support\Str::limit($row['reason'], 200) }}</td>
                                <td>{{ $row['total'] }}</td>
                            </tr>
                        @endforeach
                        </tbody>
                    </table>
                </div>
                <p class="muted" style="padding:0 16px 12px">Reasons are counted as stored; a reason that contains a number is counted per distinct text.</p>
            @endif
        </section>
    </div>
@endsection
