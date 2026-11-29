@extends('layouts.app')

@section('title', 'Scope Enforcer')
@section('subtitle', 'Admin · dry run against a stored version')

@section('content')
    @include('scope-enforcer._nav', ['active' => 'profiles'])

    <p><a class="btn btn-ghost btn-sm" href="{{ route('scope-enforcer.profiles') }}">← Profiles</a></p>

    <div class="alert" role="note">
        <span class="alert-icon">i</span>
        <div>
            <strong>Dry run for <span class="mono">{{ $profile }}</span> {{ $version }}.</strong>
            It shows the decision this version would give. It issues no authorization and executes nothing.
            @if ($detail->isOk() && $detail->data['state'] === 'active')<span class="faint">This is the active version.</span>@endif
        </div>
    </div>

    @if ($result)
        <section class="card" style="margin-bottom:14px" id="eval-result">
            <div class="card-head"><h2>Result</h2></div>
            <div class="card-body">
                @if ($result['ok'])
                    <dl class="kv">
                        <dt>Decision</dt><dd><span class="badge badge-{{ strtolower($result['decision'] ?? 'neutral') }}">{{ $result['decision'] ?? '—' }}</span> <span class="faint">risk {{ $result['risk_level'] ?? '—' }}</span></dd>
                        <dt>Profile</dt><dd class="mono">{{ $result['profile_id'] ?? '—' }} · policy {{ $result['policy_version'] ?? '—' }}</dd>
                        <dt>Reasons</dt><dd>@if ($result['reasons'] === [])none @else<ul style="margin:0;padding-left:18px">@foreach ($result['reasons'] as $r)<li>{{ $r }}</li>@endforeach</ul>@endif</dd>
                    </dl>
                @else
                    <p>{{ $result['detail'] ?: $result['state'] }}@if ($result['code']) ({{ $result['code'] }})@endif. Nothing was evaluated.</p>
                @endif
            </div>
        </section>
    @endif

    <section class="card">
        <div class="card-head"><h2>Command</h2><span class="hint">structured fields; there is no free-form command line</span></div>
        <div class="card-body">
            <form method="POST" action="{{ route('scope-enforcer.profiles.evaluate', [$profile, $version]) }}" id="evaluate-form">
                @csrf
                <div class="row">
                    <div><label for="tool">Tool</label><input id="tool" type="text" name="tool" maxlength="32" value="{{ old('tool', $old['tool'] ?? 'nmap') }}" required></div>
                    <div><label for="action">Action</label><input id="action" type="text" name="action" maxlength="64" value="{{ old('action', $old['action'] ?? 'service_detection') }}" required></div>
                    <div><label for="target">Target</label><input id="target" type="text" name="target" maxlength="253" value="{{ old('target', $old['target'] ?? '') }}" required></div>
                </div>
                <label for="parameters_text" style="margin-top:12px">Parameters <span class="faint">(one per line)</span></label>
                <textarea id="parameters_text" name="parameters_text" rows="5" cols="40" spellcheck="false">{{ old('parameters_text', $old['parameters_text'] ?? '') }}</textarea>
                @foreach (['tool', 'action', 'target', 'parameters_text'] as $f)@error($f)<div class="field-error">{{ $message }}</div>@enderror @endforeach
                <div class="row" style="margin-top:12px"><button class="btn" type="submit">Evaluate</button></div>
            </form>
        </div>
    </section>
@endsection
