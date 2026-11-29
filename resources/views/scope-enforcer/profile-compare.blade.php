@extends('layouts.app')

@section('title', 'Scope Enforcer')
@section('subtitle', 'Admin · compare two versions')

@section('content')
    @include('scope-enforcer._nav', ['active' => 'profiles'])

    <p><a class="btn btn-ghost btn-sm" href="{{ route('scope-enforcer.profiles') }}">← Profiles</a></p>

    @if (! $versions->isOk())
        <div class="alert tone-warn" role="status" id="compare-unavailable"><span class="alert-icon">!</span><div><strong>The versions cannot be read.</strong> {{ $versions->message }}</div></div>
    @else
        @php $options = $versions->data['versions']; $sel = fn ($ref, $v) => $ref !== null && $ref[0] === $v['profile_id'] && $ref[1] === $v['version']; @endphp
        <section class="card" style="margin-bottom:14px">
            <div class="card-head"><h2>Choose two versions</h2></div>
            <div class="card-body">
                <form method="GET" action="{{ route('scope-enforcer.profiles.compare') }}" id="compare-select">
                    <div class="row">
                        @foreach (['a' => 'A (reference)', 'b' => 'B (to compare)'] as $name => $label)
                            @php $cur = $name === 'a' ? $a : $b; @endphp
                            <div>
                                <label for="sel-{{ $name }}">{{ $label }}</label>
                                <select id="sel-{{ $name }}" name="{{ $name }}" required>
                                    <option value="">—</option>
                                    @foreach ($options as $v)
                                        <option value="{{ $v['profile_id'] }}:{{ $v['version'] }}" @selected($sel($cur, $v))>{{ $v['profile_id'] }} {{ $v['version'] }} ({{ $v['state'] }})</option>
                                    @endforeach
                                </select>
                            </div>
                        @endforeach
                        <div style="align-self:flex-end"><button class="btn" type="submit">Compare</button></div>
                    </div>
                </form>
            </div>
        </section>
    @endif

    @if ($error)
        <div class="alert tone-warn" role="status" id="compare-error"><span class="alert-icon">!</span><div><strong>One of the versions cannot be read.</strong> {{ $error }}</div></div>
    @endif

    @if ($diff !== null)
        <section class="card" style="margin-bottom:14px">
            <div class="card-head"><h2>Difference</h2><span class="hint">{{ $diff['total'] }} change(s)@if ($diff['truncated']) · first {{ count($diff['changes']) }} shown @endif · display only, computed here; the dry run below is the Scope Enforcer's own answer</span></div>
            @if ($diff['changes'] === [])
                <div class="empty" id="compare-same">The rules, targets, tools and limits are identical.</div>
            @else
                <div class="table-wrap">
                    <table id="compare-diff" style="table-layout:fixed;width:100%">
                        <colgroup><col style="width:30%"><col style="width:9%"><col style="width:30.5%"><col style="width:30.5%"></colgroup>
                        <thead><tr><th>Where</th><th>Change</th><th>A</th><th>B</th></tr></thead>
                        <tbody>
                        @foreach ($diff['changes'] as $c)
                            <tr><td class="mono" style="word-break:break-all">{{ $c['path'] }}</td><td>{{ $c['change'] }}</td><td class="mono" style="word-break:break-all">{{ $c['a'] ?? '—' }}</td><td class="mono" style="word-break:break-all">{{ $c['b'] ?? '—' }}</td></tr>
                        @endforeach
                        </tbody>
                    </table>
                </div>
            @endif
        </section>

        <section class="card" style="margin-bottom:14px">
            <div class="card-head"><h2>Dry run of several commands on both versions</h2><span class="hint">no authorization, nothing is executed</span></div>
            <div class="card-body">
                <form method="POST" action="{{ route('scope-enforcer.profiles.compare.evaluate') }}" id="compare-form">
                    @csrf
                    <input type="hidden" name="a" value="{{ $a[0] }}:{{ $a[1] }}"><input type="hidden" name="b" value="{{ $b[0] }}:{{ $b[1] }}">
                    <label for="commands">Commands <span class="faint">(one per line: tool action target [parameters…], up to 20; each parameter is a separate word)</span></label>
                    <textarea id="commands" name="commands" rows="6" cols="80" spellcheck="false" placeholder="nmap service_detection 10.99.99.1 -sV -p 1-80">{{ old('commands', $input) }}</textarea>
                    @foreach (['commands', 'a'] as $f)@error($f)<div class="field-error">{{ $message }}</div>@enderror @endforeach
                    <div class="row" style="margin-top:12px"><button class="btn" type="submit">Evaluate on A and B</button></div>
                </form>
            </div>
        </section>

        @if ($results)
            <section class="card" id="compare-results">
                <div class="card-head"><h2>Decisions</h2><span class="hint">{{ collect($results)->filter(fn ($r) => ($r['a']['decision'] ?? null) !== ($r['b']['decision'] ?? null))->count() }} of {{ count($results) }} differ</span></div>
                <div class="table-wrap">
                    <table>
                        <thead><tr><th>Command</th><th>A: {{ $a[0] }} {{ $a[1] }}</th><th>B: {{ $b[0] }} {{ $b[1] }}</th><th>Differs</th></tr></thead>
                        <tbody>
                        @foreach ($results as $r)
                            @php $differs = ($r['a']['decision'] ?? null) !== ($r['b']['decision'] ?? null); @endphp
                            <tr data-differs="{{ $differs ? 'yes' : 'no' }}">
                                <td class="mono" style="word-break:break-all">{{ $r['line'] }}</td>
                                @foreach (['a', 'b'] as $side)
                                    <td>
                                        @if ($r[$side]['ok'])<span class="badge badge-{{ strtolower($r[$side]['decision'] ?? 'neutral') }}">{{ $r[$side]['decision'] ?? '—' }}</span> <span class="faint">{{ $r[$side]['risk'] }}</span>@if ($r[$side]['reason'])<div class="faint">{{ $r[$side]['reason'] }}</div>@endif
                                        @else<span class="faint">not evaluated ({{ $r[$side]['state'] }})</span>@endif
                                    </td>
                                @endforeach
                                <td>{{ $differs ? 'yes' : 'no' }}</td>
                            </tr>
                        @endforeach
                        </tbody>
                    </table>
                </div>
            </section>
        @endif
    @endif
@endsection
