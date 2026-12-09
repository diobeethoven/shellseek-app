{{-- Tools of one policy version compared with this machine. Display only: it never changes a decision.
     $summary comes from ProfileToolSummary::summarize(). $installRoute (admin only) posts the install of the missing ones. --}}
@if ($summary)
    <section class="card" style="margin-bottom:14px" id="tool-summary">
        <div class="card-head"><h2>Tools on this machine</h2></div>
        <div class="card-body stack">
            <p>
                <strong>{{ $summary['total'] }}</strong> tools in this profile:
                <strong id="tools-installed">{{ count($summary['installed']) }}</strong> installed,
                <strong id="tools-missing">{{ count($summary['missing']) }}</strong> not installed
                @if (count($summary['unknown']) > 0)
                    and <strong id="tools-unknown">{{ count($summary['unknown']) }}</strong> not known to this application
                @endif.
            </p>
            <p class="muted">Tools run on this machine (Parrot OS), never on the Scope Enforcer. The Scope Enforcer still decides ALLOW, WARNING or DENY for every command; this only shows what can actually run here.</p>

            @if ($summary['missing'] !== [])
                <details class="more" open>
                    <summary>Not installed ({{ count($summary['missing']) }})</summary>
                    <ul class="plain">
                        @foreach ($summary['missing'] as $m)
                            <li><span class="mono">{{ $m['tool'] }}</span>@if ($m['suggestion']) <span class="faint">→</span> <code class="mono">{{ $m['suggestion'] }}</code>@else <span class="faint">(no package name in the catalog)</span>@endif</li>
                        @endforeach
                    </ul>
                </details>
            @endif
            @if ($summary['unknown'] !== [])
                <details class="more">
                    <summary>Not known to this application ({{ count($summary['unknown']) }})</summary>
                    <p class="muted">The policy has rules for these, but the tool catalog (<span class="mono">config/tools.php</span>) has no entry, so this application cannot run them. They stay decided by the Scope Enforcer.</p>
                    <p class="mono">{{ implode(', ', $summary['unknown']) }}</p>
                </details>
            @endif
            @if ($summary['installed'] !== [])
                <details class="more">
                    <summary>Installed ({{ count($summary['installed']) }})</summary>
                    <p class="mono">{{ implode(', ', $summary['installed']) }}</p>
                </details>
            @endif

            @isset($installRoute)
                @if ($summary['missing'] !== [])
                    @if ($summary['can_install'])
                        <form method="POST" action="{{ $installRoute }}" data-confirm="Install the {{ count($summary['missing']) }} missing tool(s) with apt? Packages come from the tool catalog only.">
                            @csrf<button class="btn btn-sm" type="submit" id="install-tools">Install missing tools</button>
                        </form>
                    @else
                        <p class="muted">Installing from here is switched off (<span class="mono">TOOL_INSTALL_ENABLED</span>). Install the packages above yourself in a terminal.</p>
                    @endif
                @endif
            @endisset
        </div>
    </section>
@endif
