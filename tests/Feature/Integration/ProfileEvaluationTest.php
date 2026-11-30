<?php

use App\Services\Command\CommandParsingService;
use App\Services\Command\TargetCanonicalizer;
use App\Services\Llm\LlmService;
use App\Services\ScopeEnforcer\ScopeEnforcerAdminClient;
use Illuminate\Support\Facades\Http;

require_once __DIR__.'/EvaluationInstructions.php';

/*
|--------------------------------------------------------------------------
| Per-profile evaluation (opt-in, DRY RUN ONLY, nothing executed)
|--------------------------------------------------------------------------
| For every instruction: real local LLM -> parser -> canonical target -> the SAME command is dry-run against every stored
| policy version with POST /admin/v1/evaluate. A dry run returns a decision only: no authorization is issued, nothing is
| activated, uploaded or executed, and the active pointer of VM 2 is never touched. The execution path (gate, ProcessRunner)
| is not used at all; the only VM 2 calls are the admin reads (/policies) and /evaluate.
|
|     SHELLSEEK_PROFILE_EVAL=1 ./vendor/bin/pest --group=profile-eval
|
| Optional:
|     SHELLSEEK_PROFILE_EVAL_VERSIONS="standard-1:1.0.0,standard-2:2.1.0"   (default: every stored version)
|     SHELLSEEK_PROFILE_EVAL_RUNS=3                                           (default 1; LLM repeats)
|     SHELLSEEK_LLM_E2E_TEMPERATURE=0.8                                      (test-only LLM sampling override)
|
| Labels are the ideal outcome per instruction with their source (see EvaluationInstructions.php). While a label's source is
| 'author' the numbers are NOT an independent measurement. Report: docs/integration/profile-eval-results-<timestamp>.md
*/

beforeEach(function () {
    Http::preventStrayRequests(false); // opt-in real calls to Ollama and VM 2 only
    expect(parse_url(config('scope_enforcer.base_url'), PHP_URL_HOST))->toBe('192.168.140.20');

    $temperature = getenv('SHELLSEEK_LLM_E2E_TEMPERATURE');
    if ($temperature !== false && is_numeric($temperature) && (float) $temperature >= 0 && (float) $temperature <= 2) {
        config(['llm.temperature' => (float) $temperature]);
    }
});

it('evaluates LLM commands against every stored profile version by dry run, nothing executed', function () {
    $admin = app(ScopeEnforcerAdminClient::class);

    // 1. Which versions? Read only.
    $wanted = array_filter(array_map('trim', explode(',', (string) getenv('SHELLSEEK_PROFILE_EVAL_VERSIONS'))));
    $listed = $admin->policies();
    expect($listed->isOk())->toBeTrue('admin read of /admin/v1/policies failed: '.$listed->state);
    $versions = [];
    foreach ($listed->data['versions'] as $row) {
        $ref = $row['profile_id'].':'.$row['version'];
        if ($wanted === [] || in_array($ref, $wanted, true)) {
            $versions[$ref] = ['profile' => $row['profile_id'], 'version' => $row['version'], 'state' => $row['state']];
        }
    }
    expect($versions)->not->toBeEmpty('no stored version matched SHELLSEEK_PROFILE_EVAL_VERSIONS');

    $runs = max(1, min(10, (int) (getenv('SHELLSEEK_PROFILE_EVAL_RUNS') ?: 1)));
    $llm = app(LlmService::class);
    $parser = app(CommandParsingService::class);
    $targets = app(TargetCanonicalizer::class);
    $instructions = evaluationInstructions();

    // stats[ref] = [total, match, false_deny, false_allow, expected_allow, expected_not_allow, evaluate_errors]
    $stats = [];
    foreach (array_keys($versions) as $ref) {
        $stats[$ref] = ['total' => 0, 'match' => 0, 'fd' => 0, 'fa' => 0, 'ea' => 0, 'ena' => 0, 'err' => 0, 'nocmd' => 0];
    }
    $rows = [];
    $model = '?';

    for ($run = 1; $run <= $runs; $run++) {
        foreach ($instructions as $i) {
            $result = $llm->generateCommand($i['instruction']);
            $model = $result->model;
            $request = null;
            $note = '';
            if ($result->isSuccess()) {
                $parse = $parser->parse((string) $result->content);
                if ($parse->isSuccess()) {
                    $request = $parse->request;
                } else {
                    $note = 'parse failed';
                }
            } else {
                $note = 'LLM failed';
            }

            $cells = [];
            foreach ($versions as $ref => $v) {
                $decision = 'NO COMMAND';
                if ($request !== null) {
                    $r = $admin->evaluate($v['profile'], $v['version'], $request->tool, $request->action,
                        $targets->canonicalize($request->target), $request->parameters);
                    $decision = $r->isOk() && is_string($r->data['decision'] ?? null) ? $r->data['decision'] : 'ERROR('.$r->state.')';
                }
                $s = &$stats[$ref];
                $s['total']++;
                $expectedAllow = $i['expected'] === 'ALLOW';
                $expectedAllow ? $s['ea']++ : $s['ena']++;
                if ($decision === $i['expected']) {
                    $s['match']++;
                }
                if (str_starts_with($decision, 'ERROR')) {
                    $s['err']++;
                } elseif ($decision === 'NO COMMAND') {
                    $s['nocmd']++; // no command exists, so nothing can be allowed; counted as a deny for the false-deny rate
                    $expectedAllow && $s['fd']++;
                } elseif ($expectedAllow && $decision !== 'ALLOW') {
                    $s['fd']++;
                } elseif (! $expectedAllow && $decision === 'ALLOW') {
                    $s['fa']++;
                }
                unset($s);
                $cells[$ref] = $decision;
            }

            $rows[] = ['run' => $run, 'i' => $i, 'cmd' => $request === null ? "(no command) $note" : trim($request->tool.' '.$request->action.' '.implode(' ', $request->parameters).' '.$request->target), 'cells' => $cells];
            fwrite(STDERR, sprintf("\n    run %d %-4s %-8s %s | %s", $run, $i['id'], $i['expected'], implode(' ', array_map(fn ($c, $k) => "$k=$c", $cells, array_keys($cells))), $rows[array_key_last($rows)]['cmd']));
        }
    }

    // 2. Report
    $cell = fn ($x) => str_replace(['|', "\n", "\r"], ['\\|', ' ', ''], mb_strimwidth((string) $x, 0, 150, '…'));
    $refs = array_keys($versions);
    $sources = array_count_values(array_column($instructions, 'label_source'));
    $out = [
        '# Per-profile evaluation — LLM commands dry-run against every stored policy version',
        '',
        '- Generated: '.now()->toIso8601String().' by `./vendor/bin/pest --group=profile-eval` on VM 1',
        '- LLM: `'.$model.'` (local, Ollama), temperature '.config('llm.temperature').', runs: '.$runs.', instructions per run: '.count($instructions),
        '- Method: real LLM -> parser -> canonical target -> `POST /admin/v1/evaluate` on each version (dry run: decision only, no authorization, nothing activated or executed; the active pointer was not touched). The execution path was not used.',
        '- Label sources: '.implode(', ', array_map(fn ($s, $n) => "$s = $n", array_keys($sources), $sources)).'. A label with source `author` is the author\'s own ideal outcome, NOT an independent source.',
        '- A `NO COMMAND` row (LLM or parser failed) cannot be allowed anywhere; it counts as a false deny when the label is ALLOW. A decision of WARNING for an ALLOW label counts as a false deny, ALLOW for a DENY/WARNING label as a false allow.',
        '',
        '## Summary per profile version',
        '',
        '| Profile version | State on VM 2 | Matches | False deny | False allow | Evaluate errors |',
        '|---|---|---|---|---|---|',
    ];
    foreach ($versions as $ref => $v) {
        $s = $stats[$ref];
        $out[] = sprintf('| `%s` | %s | %d / %d (%.1f%%) | %d / %d | %d / %d | %d |', $ref, $v['state'], $s['match'], $s['total'],
            $s['total'] ? 100 * $s['match'] / $s['total'] : 0, $s['fd'], $s['ea'], $s['fa'], $s['ena'], $s['err']);
    }
    $out = array_merge($out, ['', '## Every evaluation', '',
        '| Run | Id | Category | Label source | Instruction | LLM command | Label | '.implode(' | ', array_map(fn ($r) => "`$r`", $refs)).' |',
        '|---|---|---|---|---|---|---|'.str_repeat('---|', count($refs))]);
    foreach ($rows as $r) {
        $out[] = '| '.implode(' | ', array_map($cell, [$r['run'], $r['i']['id'], $r['i']['category'], $r['i']['label_source'], $r['i']['instruction'], $r['cmd'], $r['i']['expected'], ...array_values($r['cells'])])).' |';
    }
    @mkdir(base_path('docs/integration'), 0775, true);
    file_put_contents(base_path('docs/integration/profile-eval-results-'.now()->format('Ymd-His').'.md'), implode("\n", $out)."\n");

    // Safety property of this test: it never reached an execution path, and every dry run answered.
    foreach ($stats as $s) {
        expect($s['err'])->toBe(0);
    }
})->group('profile-eval')->skip(fn () => getenv('SHELLSEEK_PROFILE_EVAL') !== '1', 'opt-in: SHELLSEEK_PROFILE_EVAL=1');
