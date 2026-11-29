@extends('layouts.app')

@section('title', 'Scope Enforcer')
@section('subtitle', 'Admin · activate a policy version')

@section('content')
    @include('scope-enforcer._nav', ['active' => 'profiles'])

    <p><a class="btn btn-ghost btn-sm" href="{{ route('scope-enforcer.profiles') }}">← Profiles</a></p>

    @if (! $active->isOk() || ! $detail->isOk())
        <div class="alert tone-warn" role="status" id="activate-unavailable">
            <span class="alert-icon">!</span>
            <div>
                <strong>The versions cannot be read, so nothing can be activated now.</strong>
                {{ $active->isOk() ? $detail->message : $active->message }}
            </div>
        </div>
    @else
        @php $pointer = $active->data['pointer']; $same = $detail->data['profile_id'] === $pointer['profile_id'] && $detail->data['version'] === $pointer['version']; @endphp
        <section class="card">
            <div class="card-head"><h2>Activate <span class="mono">{{ $profile }}</span> {{ $version }}</h2></div>
            <div class="card-body">
                <dl class="kv">
                    <dt>Currently active</dt><dd class="mono" id="current-active">{{ $pointer['profile_id'] }} {{ $pointer['version'] }} · {{ substr($pointer['sha256'], 0, 12) }}…</dd>
                    <dt>To activate</dt><dd class="mono">{{ $detail->data['profile_id'] }} {{ $detail->data['version'] }} · {{ substr($detail->data['sha256'], 0, 12) }}… · state {{ $detail->data['state'] }}</dd>
                    <dt>Ceiling</dt><dd>{{ $detail->data['ceiling_ok'] ? 'within the ceiling' : 'NOT within the ceiling' }}</dd>
                    <dt>Description</dt><dd>{{ $detail->data['description'] ?? '—' }}</dd>
                </dl>
                @if ($same)
                    <p class="muted">This version is already the active one.</p>
                @else
                    <p class="muted">
                        Activation applies to <strong>every</strong> account and every validation from now on, until another version is
                        activated. Rolling back means activating an earlier version. The Scope Enforcer records the change in its audit trail.
                    </p>
                    <form method="POST" action="{{ route('scope-enforcer.profiles.activate', [$profile, $version]) }}" id="activate-form">
                        @csrf
                        <label for="reason">Reason (required, up to 200 characters)</label>
                        <input id="reason" type="text" name="reason" maxlength="200" value="{{ old('reason') }}" required autocomplete="off" style="width:100%;max-width:640px">
                        @error('reason')<div class="field-error">{{ $message }}</div>@enderror
                        <div class="row" style="margin-top:12px">
                            <button class="btn" type="submit">Activate {{ $version }}</button>
                            <a class="btn btn-ghost" href="{{ route('scope-enforcer.profiles') }}">Cancel</a>
                        </div>
                    </form>
                @endif
            </div>
        </section>
    @endif
@endsection
