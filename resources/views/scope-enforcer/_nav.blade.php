{{-- Sub-navigation of the read-only Scope Enforcer tab. $active is status|tools|decisions|profiles. --}}
<nav class="filters" aria-label="Scope Enforcer sections" style="margin-bottom:14px">
    @foreach ([
        'status' => ['Status', 'scope-enforcer.status'],
        'tools' => ['Known tools', 'scope-enforcer.tools'],
        'decisions' => ['Decision summary', 'scope-enforcer.decisions'],
        'profiles' => ['Profiles', 'scope-enforcer.profiles'],
    ] as $key => [$label, $route])
        <a @class(['chip', 'active' => $active === $key]) href="{{ route($route) }}" @if ($active === $key) aria-current="page" @endif>{{ $label }}</a>
    @endforeach
</nav>
