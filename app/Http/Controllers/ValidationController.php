<?php

namespace App\Http\Controllers;

use App\Models\ActivityLog;
use App\Services\Recon\WarningApprovalPolicy;
use Illuminate\View\View;

class ValidationController extends Controller
{
    public function show(ActivityLog $log, WarningApprovalPolicy $warningApproval): View
    {
        ActivityLog::abortUnlessVisible($log);

        return view('validations.show', [
            'log' => $log,
            'warningApprovalEnabled' => $warningApproval->isEnabled(),
        ]);
    }
}
