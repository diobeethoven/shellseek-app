{{-- Output of an authorized execution (only present if ExecutionService ran). --}}
@if ($log->execution_status)
    <details class="tool terminal" open aria-label="Terminal output">
        <summary>
            <span class="tool-chev" aria-hidden="true"></span>
            <span class="tool-name">Terminal</span>
            <span class="tool-arg">{{ $log->argv ? implode(' ', $log->argv) : '' }}</span>
            <span class="tool-meta">{{ $log->execution_status }} · exit {{ $log->exit_code ?? 'n/a' }}@if ($log->execution_duration_ms) · {{ number_format($log->execution_duration_ms / 1000, 1) }}s @endif</span>
        </summary>
        <div class="tool-body terminal-body">
            @if ($log->argv)<pre class="terminal-cmd"><span class="prompt" aria-hidden="true">$ </span>{{ implode(' ', $log->argv) }}</pre>
            @elseif ($log->execution_status === 'disabled' && $log->tool !== null)<pre class="terminal-cmd"><span class="prompt" aria-hidden="true">$ </span>{{ trim($log->tool.' '.implode(' ', $log->parameters ?? []).' '.$log->target) }}</pre>@endif
            @if ($log->execution_reason)<p class="terminal-note">{{ $log->execution_reason }}</p>@endif
            @if ($log->execution_status === 'disabled')
                <p class="terminal-note">Nothing was run, so there is no output. To see real output, an operator must set <code>EXECUTION_ENABLED=true</code> on this machine for an approved run; the command above is what would have been executed.</p>
            @else
                <pre class="terminal-out">{{ $log->stdout ?: '(no output)' }}</pre>
            @endif
            @if ($log->stderr)<pre class="terminal-out terminal-err">{{ $log->stderr }}</pre>@endif
        </div>
    </details>
@endif
