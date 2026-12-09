<?php

namespace App\Http\Controllers;

use App\Http\Requests\EditPendingActionRequest;
use App\Models\PendingAction;
use App\Services\Recon\ActionPresenter;
use App\Services\Recon\ActionResult;
use App\Services\Recon\ConfirmationService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;

/**
 * Approve (WARNING only) / Install (missing tool) / Execute / Edit / Cancel on a pending action. The browser sends only the
 * action id (and, for edit, target + parameters) plus the CSRF token; the
 * decision and the signed authorization stay on the server. Only the owner
 * may act; anyone else gets 404 (no probing of ids).
 */
class PendingActionController extends Controller
{
    // Services are injected into the actions, not the constructor: Laravel builds
    // the controller before the auth/active middleware runs, and a guest must
    // never cause a pipeline service to be built (RouteProtectionTest).

    public function show(Request $request, PendingAction $pending, ActionPresenter $presenter): JsonResponse
    {
        $this->authorizeOwner($request, $pending);

        return response()->json($presenter->payload($pending, $pending->status, 'Current state of the action.'));
    }

    public function approve(Request $request, PendingAction $pending, ConfirmationService $confirmations, ActionPresenter $presenter): JsonResponse|RedirectResponse
    {
        $this->authorizeOwner($request, $pending);

        return $this->respond($request, $presenter, $confirmations->approve($pending), $pending);
    }

    public function install(Request $request, PendingAction $pending, ConfirmationService $confirmations, ActionPresenter $presenter): JsonResponse|RedirectResponse
    {
        $this->authorizeOwner($request, $pending);

        // "Install and run" (run=1) or install only; the package comes from the catalog, never from the request.
        return $this->respond($request, $presenter, $confirmations->install($pending, $request->boolean('run')), $pending);
    }

    public function execute(Request $request, PendingAction $pending, ConfirmationService $confirmations, ActionPresenter $presenter): JsonResponse|RedirectResponse
    {
        $this->authorizeOwner($request, $pending);

        return $this->respond($request, $presenter, $confirmations->execute($pending), $pending);
    }

    public function edit(EditPendingActionRequest $request, PendingAction $pending, ConfirmationService $confirmations, ActionPresenter $presenter): JsonResponse|RedirectResponse
    {
        $this->authorizeOwner($request, $pending);

        return $this->respond($request, $presenter, $confirmations->edit($pending, (string) $request->validated('target'), $request->parameters()), $pending);
    }

    public function cancel(Request $request, PendingAction $pending, ConfirmationService $confirmations, ActionPresenter $presenter): JsonResponse|RedirectResponse
    {
        $this->authorizeOwner($request, $pending);

        return $this->respond($request, $presenter, $confirmations->cancel($pending), $pending);
    }

    private function authorizeOwner(Request $request, PendingAction $pending): void
    {
        abort_unless($pending->isOwnedBy($request->user()), 404);
    }

    private function respond(Request $request, ActionPresenter $presenter, ActionResult $result, PendingAction $original): JsonResponse|RedirectResponse
    {
        if ($request->expectsJson()) {
            return response()->json(
                $presenter->payload($result->pending, $result->status, $result->message, $result->log, $result->previous),
                $result->http,
            );
        }

        $flash = ['message' => $result->message, 'tone' => $result->tone, 'status' => $result->status];
        $logId = ($result->log ?? $result->pending?->activityLog ?? $original->activityLog)?->id;

        return $logId === null
            ? redirect()->route('recon.index')->with('recon', $flash)
            : redirect()->route('recon.show', $logId)->with('recon', $flash);
    }
}
