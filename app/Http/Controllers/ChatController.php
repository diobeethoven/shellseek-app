<?php

namespace App\Http\Controllers;

use App\Http\Requests\ReconRequest;
use App\Models\ActivityLog;
use App\Services\Recon\ActionPresenter;
use App\Services\Recon\ReconPipeline;
use App\Services\Recon\WarningApprovalPolicy;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\View\View;

/**
 * Reconnaissance flow: natural-language instruction in, validated command out
 * (stored as a pending action; executed only after the user confirms). The
 * flow lives in ReconPipeline and ConfirmationService.
 *
 * Post/Redirect/Get: after the pipeline ran, the browser is redirected to the
 * stored result (GET /recon/{log}), so a page refresh can never re-run the
 * LLM, the validation or an execution.
 */
class ChatController extends Controller
{
    public function index(): View
    {
        return view('recon.index');
    }

    public function show(ActivityLog $log, WarningApprovalPolicy $warningApproval): View
    {
        ActivityLog::abortUnlessVisible($log);

        return view('recon.show', [
            'log' => $log,
            'pending' => $log->pendingAction,
            'warningApprovalEnabled' => $warningApproval->isEnabled(),
        ]);
    }

    public function store(ReconRequest $request, ReconPipeline $pipeline, ActionPresenter $presenter): RedirectResponse|JsonResponse
    {
        // prepare only: nothing is executed until the user confirms (PendingActionController)
        $outcome = $pipeline->prepare((string) $request->validated('instruction'), $request->user()->id);

        if ($request->expectsJson()) {
            return response()->json(
                $presenter->payload($outcome->pending, $outcome->status->value, $outcome->message, $outcome->logId === null ? null : ActivityLog::find($outcome->logId)),
                $outcome->pending !== null || $outcome->logId !== null ? 200 : 500,
            );
        }

        $flash = [
            'message' => $outcome->message,
            'tone' => $outcome->status->tone(),
            'status' => $outcome->status->value,
        ];

        if ($outcome->logId !== null) {
            return redirect()->route('recon.show', $outcome->logId)->with('recon', $flash);
        }

        return redirect()->route('recon.index')->withInput()->with('recon', $flash);
    }
}
