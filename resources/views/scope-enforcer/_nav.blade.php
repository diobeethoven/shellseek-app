{{-- Sub-navigation of the read-only Scope Enforcer tab. $active is status|tools|decisions|profiles. --}}
<nav class="filters" aria-label="Scope Enforcer sections" style="margin-bottom:14px">
    @foreach ([
        'status' => ['Overview', 'scope-enforcer.status'],
        'profiles' => ['Profiles', 'scope-enforcer.profiles'],
        'decisions' => ['Decisions', 'scope-enforcer.decisions'],
        'tools' => ['Tool catalog', 'scope-enforcer.tools'],
    ] as $key => [$label, $route])
        <a @class(['chip', 'active' => $active === $key]) href="{{ route($route) }}" @if ($active === $key) aria-current="page" @endif>{{ $label }}</a>
    @endforeach
</nav>
