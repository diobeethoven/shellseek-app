<?php

/*
|--------------------------------------------------------------------------
| Human approval of WARNING decisions (phase 4), OFF by default
|--------------------------------------------------------------------------
| When off, a WARNING is held and only Edit / Cancel exist (the behaviour
| before phase 4). When on, the user may choose "Continue": the application
| asks the Scope Enforcer (VM 2) to approve the same command again. Only VM 2
| issues the signed approval authorization (auth_version 3, kind "approval");
| Laravel never approves anything itself and the ExecutionGate still verifies
| it. Only the literal value WARNING_APPROVAL_ENABLED=true turns it on.
| The approval token lives in a mode 600 file (config/scope_enforcer.php).
*/

return [

    'enabled' => env('WARNING_APPROVAL_ENABLED', false) === true,

];
