{{-- Sal, the pixel shell that sits on the Recon Workspace composer. Decorative only: it reads what the page already does,
     sends nothing and decides nothing. $status is the result of the request shown on this page ('done', 'error' or ''). --}}
@props(['status' => ''])
<div class="sal" data-sal data-sal-status="{{ $status }}" data-sal-sleep-ms="180000" aria-hidden="true" hidden>
    <div class="sal-tilt">
        <div class="sal-body">
            {{-- The supplied sprite, unchanged. --}}
            {!! file_get_contents(public_path('images/sal.svg')) !!}
            <svg class="sal-scope" width="28" height="12" viewBox="0 0 14 6" shape-rendering="crispEdges" focusable="false">
                <rect x="0" y="2" width="2" height="2" fill="#061525"/>
                <rect x="2" y="1" width="5" height="4" fill="#16557F"/>
                <rect x="3" y="2" width="3" height="1" fill="#6CC3EC"/>
                <rect x="7" y="0" width="5" height="6" fill="#061525"/>
                <rect x="8" y="1" width="3" height="4" fill="#2B8CC4"/>
                <rect x="12" y="1" width="2" height="4" fill="#6CC3EC"/>
            </svg>
        </div>
    </div>
    <span class="sal-zzz"><i>z</i><i>z</i><i>z</i></span>
</div>
<link rel="stylesheet" href="{{ asset('css/sal.css') }}">
<script src="{{ asset('js/sal.js') }}" defer></script>
