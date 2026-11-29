@extends('layouts.app')

@section('title', 'Scope Enforcer')
@section('subtitle', 'Read-only · guidance from the Scope Enforcer')

@section('content')
    @include('scope-enforcer._nav', ['active' => 'profiles'])

    <p><a class="btn btn-ghost btn-sm" href="{{ route('scope-enforcer.profiles') }}">← Profiles</a></p>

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
