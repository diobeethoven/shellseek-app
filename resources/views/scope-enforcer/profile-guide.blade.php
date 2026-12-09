@extends('layouts.app')

@section('title', 'Scope Enforcer')
@section('subtitle', 'Read-only · guidance from the Scope Enforcer')

@section('content')
    @include('scope-enforcer._nav', ['active' => 'profiles'])

    <p><a class="btn btn-ghost btn-sm" href="{{ route('scope-enforcer.profiles') }}">← Profiles</a></p>

    <section class="card" style="margin-bottom:14px" id="guide-steps">
        <div class="card-head"><h2>Configure a custom profile, step by step</h2><span class="hint">written by this application; the rules below come from the Scope Enforcer</span></div>
        <div class="card-body">
            <ol>
                <li><strong>Start from a stored version.</strong> Open Profiles and pick a version (for example the active one).</li>
                <li><strong>Make a stricter copy.</strong> On the version page choose "Create a new, inactive version with tighter limits". You can only tighten numeric limits (a maximum goes down, a minimum goes up) and switch tools off. You cannot loosen anything or add a tool.</li>
                <li><strong>Or upload your own file</strong> (admin). The file must be JSON. Drag it onto the upload page or choose it. YAML is not accepted by the Scope Enforcer.</li>
                <li><strong>Check only.</strong> "Check only" sends the file for validation and stores nothing. The Scope Enforcer checks the schema, compiles the rules and compares them with the ceiling of this installation. If the file does not match, you see which part and why.</li>
                <li><strong>Upload as inactive.</strong> A valid file is stored as a new INACTIVE version. It never overwrites an existing version and changes no decision yet.</li>
                <li><strong>Check the tools.</strong> The version page lists the tools the profile uses and whether they are installed on the Parrot OS host that runs them. Missing tools can be installed there if installing is switched on.</li>
                <li><strong>Dry run and compare.</strong> Try example commands on the new version and compare the decisions with the active one. Nothing is executed.</li>
                <li><strong>Activate.</strong> Give a reason and confirm. From then on the Scope Enforcer decides every command with that profile; the previous version can be restored by activating it again.</li>
            </ol>
            <p class="muted">Whatever the profile says, the Scope Enforcer on VM 2 stays the only source of ALLOW, WARNING and DENY, and its ceiling cannot be changed from this application.</p>
        </div>
    </section>

    @if (! $guidance->isOk())
        <div class="alert tone-warn" role="status" id="guide-unavailable"><span class="alert-icon">!</span><div><strong>The guidance cannot be read.</strong> {{ $guidance->message }}</div></div>
    @else
        @php
            $g = $guidance->data;
            $str = fn ($v) => is_string($v) ? mb_substr($v, 0, 600) : '';
            $list = fn ($v) => is_array($v) && array_is_list($v) ? array_slice($v, 0, 40) : [];
        @endphp
        <p class="muted">This text comes from the Scope Enforcer (guidance version {{ $str($g['guidance_version'] ?? '') ?: '—' }}) and is shown as it is. This application does not rewrite it.</p>

        @if ($list($g['principles'] ?? null) !== [])
            <section class="card" style="margin-bottom:14px"><div class="card-head"><h2>Principles</h2></div><div class="card-body">
                @foreach ($list($g['principles']) as $p)@if (is_array($p))<p><strong>{{ $str($p['title'] ?? '') }}</strong><br>{{ $str($p['text'] ?? '') }}</p>@endif @endforeach
            </div></section>
        @endif
        @if ($list($g['decisions'] ?? null) !== [])
            <section class="card" style="margin-bottom:14px"><div class="card-head"><h2>What ALLOW, WARNING and DENY mean</h2></div><div class="card-body"><dl class="kv">
                @foreach ($list($g['decisions']) as $d)@if (is_array($d))<dt>{{ $str($d['decision'] ?? '') }}</dt><dd>{{ $str($d['meaning'] ?? '') }}</dd>@endif @endforeach
            </dl></div></section>
        @endif
        @if ($list($g['profiles'] ?? null) !== [])
            <section class="card" style="margin-bottom:14px"><div class="card-head"><h2>Profiles</h2></div><div class="card-body"><dl class="kv">
                @foreach ($list($g['profiles']) as $p)@if (is_array($p))<dt class="mono">{{ $str($p['profile_id'] ?? '') }}</dt><dd><strong>{{ $str($p['name'] ?? '') }}</strong> · {{ $str($p['summary'] ?? '') }}</dd>@endif @endforeach
            </dl></div></section>
        @endif
        @if (is_array($g['ceiling'] ?? null))
            <section class="card" style="margin-bottom:14px"><div class="card-head"><h2>The ceiling (what cannot be changed)</h2></div><div class="card-body">
                <p>{{ $str($g['ceiling']['text'] ?? '') }}</p>
                <ul>@foreach ($list($g['ceiling']['cannot_change'] ?? null) as $c)<li>{{ $str($c) }}</li>@endforeach</ul>
            </div></section>
        @endif
        @if ($list($g['fields'] ?? null) !== [])
            <section class="card" style="margin-bottom:14px"><div class="card-head"><h2>Fields</h2></div><div class="table-wrap"><table><thead><tr><th>Field</th><th>Meaning</th><th>Example</th></tr></thead><tbody>
                @foreach ($list($g['fields']) as $f)@if (is_array($f))<tr><td class="mono">{{ $str($f['field'] ?? '') }}</td><td>{{ $str($f['meaning'] ?? '') }}</td><td class="mono">{{ $str($f['example'] ?? '') }}</td></tr>@endif @endforeach
            </tbody></table></div></section>
        @endif
        @if ($list($g['rule_examples'] ?? null) !== [])
            <section class="card" style="margin-bottom:14px"><div class="card-head"><h2>Rule examples</h2></div><div class="card-body">
                @foreach ($list($g['rule_examples']) as $r)@if (is_array($r))<p><strong>{{ $str($r['title'] ?? '') }}</strong></p><pre class="mono" style="white-space:pre-wrap">{{ mb_substr((string) json_encode($r['snippet'] ?? null, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), 0, 1500) }}</pre>@endif @endforeach
            </div></section>
        @endif
        @if (is_array($g['formats'] ?? null))
            <section class="card"><div class="card-head"><h2>Accepted formats</h2></div><div class="card-body"><dl class="kv">
                @foreach (array_slice($g['formats'], 0, 20, true) as $k => $v)<dt class="mono">{{ $k }}</dt><dd>{{ $str($v) }}</dd>@endforeach
            </dl></div></section>
        @endif
    @endif
@endsection
