@extends('layouts.app')

@section('title', 'Scope Enforcer')
@section('subtitle', 'Tools the application knows how to run')

@section('content')
    @include('scope-enforcer._nav', ['active' => 'tools'])

    <div class="alert" role="note">
        <span class="alert-icon">i</span>
        <div>
            <strong>This is the application's tool catalog, not a policy. Being listed here does not mean a command is allowed.</strong>
            It tells the language model which action to use and tells ShellSeek how to run a tool. Which commands are allowed is
            decided only by the Scope Enforcer, and a tool that is not listed here is still sent to it (and normally denied).
        </div>
    </div>

    <section class="card">
        <div class="card-head"><h2>Tool catalog</h2><span class="hint">{{ count($tools) }} tools</span></div>
        @if ($tools === [])
            <div class="empty">No tools configured. Commands can still be validated, but nothing can be executed.</div>
        @else
            <div class="table-wrap">
                <table>
                    <thead><tr><th>Tool</th><th>Action</th><th>Target</th><th>Kind</th><th>Installed here</th></tr></thead>
                    <tbody>
                    @foreach ($tools as $tool)
                        <tr>
                            <td class="mono">{{ $tool['name'] }}</td>
                            <td class="mono">{{ $tool['action'] ?? '—' }}</td>
                            <td>{{ $tool['target'] ?? '—' }}</td>
                            <td>{{ $tool['scope'] }}</td>
                            <td>{{ $tool['installed'] ? 'yes' : 'no' }}</td>
                        </tr>
                    @endforeach
                    </tbody>
                </table>
            </div>
        @endif
    </section>
@endsection
