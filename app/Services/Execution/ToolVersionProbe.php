<?php

namespace App\Services\Execution;

/**
 * Best-effort tool version for the audit trail. Never blocks or changes a
 * result: any failure is null.
 */
interface ToolVersionProbe
{
    public function probe(string $tool): ?string;
}
