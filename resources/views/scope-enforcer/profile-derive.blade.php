@extends('layouts.app')

@section('title', 'Scope Enforcer')
@section('subtitle', 'Admin · derive a new version by tightening a copy')

@section('content')
    @include('scope-enforcer._nav', ['active' => 'profiles'])

    <p><a class="btn btn-ghost btn-sm" href="{{ route('scope-enforcer.profiles') }}">← Profiles</a></p>

    @if ($deriveErrors !== [])
        <div class="alert tone-deny" role="alert" id="derive-errors">
            <span class="alert-icon">×</span>
            <div><strong>The new version was not built.</strong><ul style="margin:6px 0 0;padding-left:18px">@foreach ($deriveErrors as $e)<li>{{ $e }}</li>@endforeach</ul></div>
        </div>
    @endif

    @if (! $doc->isOk())
        <div class="alert tone-warn" role="status" id="derive-unavailable"><span class="alert-icon">!</span><div><strong>The base version cannot be read.</strong> {{ $doc->message }}</div></div>
    @else
        <div class="alert" role="note">
            <span class="alert-icon">i</span>
            <div>
                <strong>A copy of {{ $profile }} {{ $version }} with tighter limits.</strong>
                This form can only lower a limit or switch a tool off; it cannot loosen anything. The result is a new file that is stored as an
                INACTIVE version, and the Scope Enforcer still checks its schema and its ceiling. "Check only" stores nothing.
            </div>
        </div>

        @php
            $bump = preg_match('/\A(\d+)\.(\d+)\.(\d+)\z/', $version, $m) === 1 ? $m[1].'.'.$m[2].'.'.((int) $m[3] + 1) : '1.0.0';
            $defaultId = str_starts_with($profile, 'standard-') ? 'custom' : $profile;
        @endphp

        <form method="POST" action="{{ route('scope-enforcer.profiles.derive', [$profile, $version]) }}" id="derive-form">
            @csrf
            <section class="card" style="margin-bottom:14px">
                <div class="card-head"><h2>New version</h2></div>
                <div class="card-body">
                    <div class="row">
                        <div><label for="new_profile_id">Profile id</label><input id="new_profile_id" type="text" name="new_profile_id" maxlength="32" value="{{ old('new_profile_id', $defaultId) }}" required></div>
                        <div><label for="new_version">Version</label><input id="new_version" type="text" name="new_version" maxlength="12" value="{{ old('new_version', $bump) }}" required></div>
                    </div>
                    <label for="description" style="margin-top:12px">What changed and why (shown with the version)</label>
                    <input id="description" type="text" name="description" maxlength="400" value="{{ old('description') }}" required autocomplete="off" style="width:100%;max-width:720px">
                    @foreach (['new_profile_id', 'new_version', 'description'] as $f)@error($f)<div class="field-error">{{ $message }}</div>@enderror @endforeach
                    <p class="field-help">Profile ids may not start with "standard-". An existing profile id and version are never overwritten.</p>
                </div>
            </section>

            <section class="card" style="margin-bottom:14px">
                <div class="card-head"><h2>Limits</h2><span class="hint">leave a number as it is to keep it; you can only go lower (or, for a minimum, higher)</span></div>
                @if ($byTool === [])
                    <div class="empty">This version has no numeric limits to change.</div>
                @else
                    <div class="table-wrap">
                        <table id="derive-limits">
                            <thead><tr><th>Tool</th><th>Flag</th><th>Limit</th></tr></thead>
                            <tbody>
                            @foreach ($byTool as $tool => $rules)
                                @foreach ($rules as $rule)
                                    <tr>
                                        <td class="mono">{{ $tool }}</td>
                                        <td class="mono">{{ $rule['flag'] }}</td>
                                        <td>
                                            <div class="row">
                                            @foreach ($rule['fields'] as $name => $current)
                                                @php $isMin = str_contains($name, '_min'); @endphp
                                                <div>
                                                    <label for="n-{{ $rule['key'] }}-{{ $name }}" style="font-weight:400;margin-bottom:2px">{{ $name }} <span class="faint">(now {{ $current }}, {{ $isMin ? 'not lower' : 'not higher' }})</span></label>
                                                    <input id="n-{{ $rule['key'] }}-{{ $name }}" type="text" inputmode="decimal" name="n[{{ $rule['key'] }}][{{ $name }}]" value="{{ old('n.'.$rule['key'].'.'.$name, $current) }}" size="8">
                                                </div>
                                            @endforeach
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

            <section class="card" style="margin-bottom:14px">
                <div class="card-head"><h2>Tools</h2><span class="hint">tick a tool to switch it OFF in the new version (everything it allowed becomes denied)</span></div>
                <div class="card-body">
                    <div class="row" id="derive-tools" style="gap:6px 18px">
                        @foreach ($tools as $tool)
                            <label style="font-weight:400;margin:0"><input type="checkbox" name="disable[]" value="{{ $tool }}" @checked(in_array($tool, (array) old('disable', []), true))> <span class="mono">{{ $tool }}</span></label>
                        @endforeach
                    </div>
                </div>
            </section>

            <div class="row">
                <button class="btn btn-ghost" type="submit" name="mode" value="check">Check only (do not store)</button>
                <button class="btn" type="submit" name="mode" value="upload">Create as inactive version</button>
            </div>
        </form>
    @endif
@endsection
