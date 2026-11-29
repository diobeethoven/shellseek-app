<?php

namespace Tests;

use App\Services\Execution\ToolVersionProbe;
use Illuminate\Foundation\Testing\TestCase as BaseTestCase;
use Illuminate\Support\Facades\Http;

abstract class TestCase extends BaseTestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        // No automated test may reach the network by accident (VM 2, Ollama,
        // anything). Tests fake what they need; the few real-socket tests on
        // 127.0.0.1 opt out explicitly.
        Http::preventStrayRequests();

        // No automated test may read the real signing secret: point it at a
        // path that never exists. Tests that need a secret create a DUMMY one.
        // No automated test starts a process, so the audit-only version probe is a
        // fixed stub. ProcessToolVersionProbe is tested directly with a mocked runner.
        $this->app->instance(ToolVersionProbe::class, new class implements ToolVersionProbe
        {
            public function probe(string $tool): ?string
            {
                return null;
            }
        });

        config(['scope_enforcer.signing_secret_file' => sys_get_temp_dir().'/shellseek-no-signing-secret-'.getmypid()]);
    }
}
