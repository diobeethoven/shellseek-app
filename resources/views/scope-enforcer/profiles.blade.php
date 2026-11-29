@extends('layouts.app')

@section('title', 'Scope Enforcer')
@section('subtitle', 'Read-only · policy profiles')

@section('content')
    @include('scope-enforcer._nav', ['active' => 'profiles'])

    <section class="card">
        <div class="card-head"><h2>Profiles</h2></div>
        <div class="card-body">
            <p style="margin-top:0"><strong>Not available yet.</strong></p>
            <p class="muted" style="margin-bottom:0">
                Policy profiles (Standard 1, Standard 2 and Custom) and their configuration will be available in a later update.
                Nothing on this page can be changed, and the policy stays with the Scope Enforcer.
            </p>
        </div>
    </section>
@endsection
