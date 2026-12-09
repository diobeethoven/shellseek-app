@extends('layouts.app')

@section('title', 'Scope Enforcer')
@section('subtitle', 'Admin · upload a policy version')

@section('content')
    @include('scope-enforcer._nav', ['active' => 'profiles'])

    <p><a class="btn btn-ghost btn-sm" href="{{ route('scope-enforcer.profiles') }}">← Profiles</a></p>

    @if ($report)
        <div class="alert tone-{{ $report['ok'] ? 'ok' : 'deny' }}" role="status" id="policy-report">
            <span class="alert-icon">{{ $report['ok'] ? '✓' : '×' }}</span>
            <div>
                <strong>
                    @if ($report['kind'] === 'validate')
                        {{ $report['ok'] ? 'The file passed the check. Nothing was stored.' : 'The file did not pass the check. Nothing was stored.' }}
                    @else
                        Upload rejected. Nothing was stored.
                    @endif
                </strong>
                @if (! $report['ok'] && $report['reason'])
                    <div id="reject-explanation">{{ match ($report['reason']) {
                        'invalid_json' => 'The file is not valid JSON. The Scope Enforcer accepts JSON only (not YAML).',
                        'duplicate_key' => 'The file repeats a key, which makes its meaning ambiguous, so it was refused.',
                        'schema' => 'The file does not match the policy schema (a field is missing, has the wrong type or an unknown name).',
                        'compile' => 'The rules in the file could not be compiled into a working policy.',
                        'ceiling' => 'The file does not match the rules of this installation: it asks for more than the ceiling allows.',
                        default => 'The file was not accepted by the Scope Enforcer.',
                    } }}</div>
                @endif
                @if (! $report['ok'] && $report['detail'])<div>{{ $report['detail'] }}@if ($report['code']) ({{ $report['code'] }})@endif</div>@endif
                @if ($report['reason'])<div>Reason: <span class="mono">{{ $report['reason'] }}</span></div>@endif
                @if ($report['sha256'])<div class="faint">SHA-256 {{ substr($report['sha256'], 0, 16) }}…</div>@endif
            </div>
        </div>

        @if ($report['errors'] !== [])
            <section class="card" style="margin-bottom:14px">
                <div class="card-head"><h2>Errors</h2><span class="hint">{{ count($report['errors']) }}</span></div>
                <div class="card-body"><ul>@foreach ($report['errors'] as $e)<li>{{ $e }}</li>@endforeach</ul></div>
            </section>
        @endif
        @if ($report['ceiling'] !== [])
            <section class="card" style="margin-bottom:14px">
                <div class="card-head"><h2>Ceiling violations</h2><span class="hint">the ceiling is owned by the Scope Enforcer host and cannot be changed here</span></div>
                <div class="table-wrap"><table><thead><tr><th>Code</th><th>Where</th><th>Message</th></tr></thead><tbody>
                    @foreach ($report['ceiling'] as $v)<tr><td class="mono">{{ $v['code'] }}</td><td class="mono">{{ $v['path'] }}</td><td>{{ $v['message'] }}</td></tr>@endforeach
                </tbody></table></div>
            </section>
        @endif
        @if ($report['kind'] === 'validate' && $report['diff'] !== null)
            <section class="card" style="margin-bottom:14px">
                <div class="card-head"><h2>Difference from the active version</h2><span class="hint">{{ $report['diff']['total'] ?? count($report['diff']['changes']) }} change(s)@if ($report['diff']['truncated']) · list truncated @endif</span></div>
                @if ($report['diff']['changes'] === [])
                    <div class="empty">No difference.</div>
                @else
                    <div class="table-wrap"><table id="policy-diff" style="table-layout:fixed;width:100%"><colgroup><col style="width:22%"><col style="width:9%"><col style="width:34.5%"><col style="width:34.5%"></colgroup><thead><tr><th>Where</th><th>Change</th><th>Active</th><th>This file</th></tr></thead><tbody>
                        @foreach ($report['diff']['changes'] as $c)<tr><td class="mono" style="word-break:break-all">{{ $c['path'] }}</td><td>{{ $c['change'] }}</td><td class="mono" style="word-break:break-all">{{ $c['old'] ?? '—' }}</td><td class="mono" style="word-break:break-all">{{ $c['new'] ?? '—' }}</td></tr>@endforeach
                    </tbody></table></div>
                @endif
            </section>
        @endif
        @if ($report['coverage']['verified_percent'] !== null)
            <p class="muted">Rules with a verified source: {{ $report['coverage']['verified_percent'] }}%. Rules with a verified source for their DECISION: {{ $report['coverage']['verified_decision_percent'] ?? '—' }}%.</p>
        @endif
    @endif

    <section class="card">
        <div class="card-head"><h2>Policy file</h2><span class="hint">JSON, up to 2 MB, forwarded to the Scope Enforcer as it is</span></div>
        <div class="card-body">
            <form method="POST" action="{{ route('scope-enforcer.profiles.store') }}" enctype="multipart/form-data" id="upload-form">
                @csrf
                <label for="policy">Policy file</label>
                <div class="dropzone" id="policy-drop" tabindex="0">
                    <span id="policy-drop-text">Drag a .json policy file here, or choose one below.</span>
                </div>
                <input id="policy" type="file" name="policy" accept=".json,application/json" required>
                <div class="field-error" id="policy-type-error" hidden>Only a .json file is accepted. The Scope Enforcer does not read YAML.</div>
                @error('policy')<div class="field-error">{{ $message }}</div>@enderror
                <p class="field-help">
                    This application does not read or change the file. The Scope Enforcer checks its schema, the ceiling and the hash.
                    An upload is stored as an <strong>inactive</strong> version; nothing becomes active until you activate it. A version
                    that already exists is never overwritten.
                </p>
                <div class="row" style="margin-top:12px">
                    <button class="btn btn-ghost" type="submit" formaction="{{ route('scope-enforcer.profiles.validate') }}">Check only (do not store)</button>
                    <button class="btn" type="submit">Upload as inactive version</button>
                </div>
            </form>
        </div>
    </section>
@endsection
