<?php

use App\Services\ScopeEnforcer\PolicyDiff;
use App\Services\ScopeEnforcer\PolicyEditor;

/*
| The form editor only tightens numbers and switches tools off in a COPY of a stored version; it keeps `{}` and
| `[]` apart; and the base document is never changed. The Scope Enforcer still checks the ceiling.
*/

const PE_DOC = '{"meta":{"policy_version":"2.1.0","profile_id":"standard-2","description":"Base","created_at":"2026-11-29T12:00:00Z","created_by":"build","schema_version":1},'
    .'"engagement":{"allowed_targets":[{"type":"ip","value":"10.99.99.1"}],"scope_name":"lab"},'
    .'"tools":{"nmap":{"kind":"active","flags":{"-p":{"arity":1,"port_list":{"max_ports":1000,"warning_max_ports":5000}},'
    .'"--min-rate":{"arity":1,"numeric":{"allow_max":100,"warning_max":1000}},"-sV":{"arity":0}}},'
    .'"whois":{"kind":"passive","flags":{}},'
    .'"ping":{"kind":"active","flags":{"-W":{"arity":1,"numeric":{"direction":"min","allow_min":1,"warning_min":0.2}}}}},'
    .'"runtime":{"actions":{"nmap":{"service_detection":{}},"whois":{"domain_lookup":{}},"ping":{"connectivity_check":{}}},"actions_pending":{}},'
    .'"technique_catalog":{"T1":{"name":"x"}},"explicit_deny_tools":{"rm":{"reason":"r"}}}';

function peDoc(): stdClass
{
    return json_decode(PE_DOC);
}

function peKey(string $tool, string $flag): string
{
    foreach ((new PolicyEditor)->editableRules(peDoc()) as $r) {
        if ($r['tool'] === $tool && $r['flag'] === $flag) {
            return $r['key'];
        }
    }
    throw new RuntimeException('rule not found');
}

function peDerive(array $numbers = [], array $disable = [], array $identity = []): array
{
    return (new PolicyEditor)->derive(peDoc(), 'standard-2', '2.1.0',
        $identity + ['profile_id' => 'custom', 'version' => '1.0.0', 'description' => 'Tighter ports'], $numbers, $disable, '2026-11-29T13:00:00Z');
}

it('lists the numeric limits and the active tools of a version', function () {
    $rules = (new PolicyEditor)->editableRules(peDoc());

    expect(array_map(fn ($r) => $r['tool'].' '.$r['flag'].' '.$r['kind'], $rules))->toBe(['nmap -p port_list', 'nmap --min-rate numeric', 'ping -W numeric'])
        ->and($rules[0]['fields'])->toBe(['max_ports' => 1000, 'warning_max_ports' => 5000])
        ->and($rules[2]['fields'])->toBe(['allow_min' => 1, 'warning_min' => 0.2]) // "direction" is text and not editable
        ->and((new PolicyEditor)->activeTools(peDoc()))->toBe(['nmap', 'whois', 'ping'])
        ->and(count(array_unique(array_column($rules, 'key'))))->toBe(3);
});

it('writes a new file with tighter numbers, a new identity and nothing else changed', function () {
    [$json, $errors] = peDerive([peKey('nmap', '-p') => ['max_ports' => '50', 'warning_max_ports' => '100'], peKey('nmap', '--min-rate') => ['allow_max' => '100', 'warning_max' => '1000']]);

    expect($errors)->toBe([])->and($json)->toBeString();
    $new = json_decode($json);
    expect($new->tools->nmap->flags->{'-p'}->port_list)->toEqual((object) ['max_ports' => 50, 'warning_max_ports' => 100])
        ->and($new->tools->nmap->flags->{'--min-rate'}->numeric)->toEqual((object) ['allow_max' => 100, 'warning_max' => 1000]) // unchanged
        ->and($new->meta)->toEqual((object) [
            'policy_version' => '1.0.0', 'profile_id' => 'custom', 'description' => 'Tighter ports', 'created_at' => '2026-11-29T13:00:00Z', 'created_by' => 'shellseek-form',
            'schema_version' => 1, 'parent_version' => 'standard-2:2.1.0',
        ])
        ->and($new->engagement)->toEqual(peDoc()->engagement)->and($new->explicit_deny_tools)->toEqual(peDoc()->explicit_deny_tools)->and($new->technique_catalog)->toEqual(peDoc()->technique_catalog);
    // `{}` stays an object and is not turned into `[]`
    expect($json)->toContain('"flags":{}')->toContain('"actions_pending":{}')->toContain('"service_detection":{}');
});

it('never changes the base document', function () {
    $base = peDoc();
    $before = json_encode($base);

    (new PolicyEditor)->derive($base, 'standard-2', '2.1.0', ['profile_id' => 'custom', 'version' => '1.0.0', 'description' => 'x'], [peKey('nmap', '-p') => ['max_ports' => '10']], ['whois']);

    expect(json_encode($base))->toBe($before);
});

it('refuses to loosen a limit, with the reason, and returns no file', function (array $fields, string $needle) {
    [$json, $errors] = peDerive([peKey('nmap', '-p') => $fields]);

    expect($json)->toBeNull()->and(implode(' ', $errors))->toContain($needle);
})->with([
    'max raised' => [['max_ports' => '1001'], 'can only tighten'],
    'warning raised' => [['warning_max_ports' => '9999'], 'can only tighten'],
    'warning below allow' => [['max_ports' => '500', 'warning_max_ports' => '100'], 'WARNING limit cannot be below'],
    'not a number' => [['max_ports' => 'abc'], 'whole number'],
    'decimal for a whole number' => [['max_ports' => '10.5'], 'whole number'],
    'negative' => [['max_ports' => '-1'], 'whole number'],
    'empty' => [['max_ports' => ''], 'whole number'],
    'too long' => [['max_ports' => '1234567890'], 'whole number'],
    'unknown field' => [['allow_max' => '5'], 'unknown field'],
]);

it('tightens a minimum upwards and keeps decimals', function () {
    [$json, $errors] = peDerive([peKey('ping', '-W') => ['allow_min' => '2', 'warning_min' => '0.5']]);

    expect($errors)->toBe([])->and(json_decode($json)->tools->ping->flags->{'-W'}->numeric)->toEqual((object) ['direction' => 'min', 'allow_min' => 2, 'warning_min' => 0.5]);

    [$none, $errors2] = peDerive([peKey('ping', '-W') => ['allow_min' => '0.5']]);
    expect($none)->toBeNull()->and(implode(' ', $errors2))->toContain('can only tighten');

    [, $errors3] = peDerive([peKey('ping', '-W') => ['allow_min' => '1', 'warning_min' => '1.5']]); // warning minimum above the allow minimum
    expect(implode(' ', $errors3))->toContain('WARNING minimum cannot be above the ALLOW minimum');
});

it('refuses an unknown rule key and a tampered field list', function () {
    [$json, $errors] = peDerive(['deadbeef0000' => ['max_ports' => '1']]);
    expect($json)->toBeNull()->and($errors)->toContain('Unknown rule in the form.');

    [$json2, $errors2] = peDerive([peKey('nmap', '-p') => 'not an array']);
    expect($json2)->toBeNull()->and($errors2)->toContain('Unknown rule in the form.');
});

it('switches tools off by removing them from the active actions, and only active ones, never all', function () {
    [$json, $errors] = peDerive([], ['whois']);
    expect($errors)->toBe([])->and(array_keys((array) json_decode($json)->runtime->actions))->toBe(['nmap', 'ping'])
        ->and(json_decode($json)->tools->whois)->toEqual(peDoc()->tools->whois); // the definition itself stays

    expect(peDerive([], ['curl'])[1])->toContain('Cannot switch off a tool that is not active in the base version.');
    expect(peDerive([], ['nmap', 'whois', 'ping'])[1])->toContain('At least one tool must stay active.');
});

it('validates the identity of the new file', function (array $identity, string $needle) {
    [$json, $errors] = peDerive([], [], $identity);

    expect($json)->toBeNull()->and(implode(' ', $errors))->toContain($needle);
})->with([
    'standard prefix' => [['profile_id' => 'standard-3'], 'must not start with "standard-"'],
    'upper case' => [['profile_id' => 'Custom'], 'new profile id'],
    'too long' => [['profile_id' => str_repeat('a', 33)], 'new profile id'],
    'bad version' => [['version' => '1.0'], 'look like 1.0.0'],
    'same as base' => [['profile_id' => 'standard-2', 'version' => '2.1.0'], 'differ from the base'],
    'no description' => [['description' => '  '], 'Describe the change'],
    'long description' => [['description' => str_repeat('x', 401)], 'Describe the change'],
]);

it('rejects a base that does not look like a policy file', function () {
    [$json, $errors] = (new PolicyEditor)->derive(json_decode('{"meta":{}}'), 'a', '1.0.0', ['profile_id' => 'custom', 'version' => '1.0.0', 'description' => 'x'], [], []);

    expect($json)->toBeNull()->and($errors)->toBe(['The base version does not look like a policy file.']);
});

// ------------------------------------------------------------------------ diff

it('lists added, removed and changed rules and skips the catalogue and the identity', function () {
    $b = peDoc();
    $b->tools->nmap->flags->{'-p'}->port_list->max_ports = 50;
    unset($b->tools->nmap->flags->{'-sV'});
    $b->tools->nmap->flags->{'-A'} = (object) ['arity' => 0];
    unset($b->runtime->actions->whois);
    $b->technique_catalog->T2 = (object) ['name' => 'skipped'];
    $b->meta->profile_id = 'custom';
    $b->tools->nmap->flags->{'-p'}->sources = [(object) ['type' => 'tool_doc']]; // a display-only label: ignored
    $b->explicit_deny_tools->rm->reason = 'another sentence'; // ditto

    $diff = (new PolicyDiff)->compare(peDoc(), $b);
    $paths = array_column($diff['changes'], null, 'path');

    expect($diff['total'])->toBe(4)->and($diff['truncated'])->toBeFalse()
        ->and($paths['tools.nmap.flags.-p.port_list.max_ports'])->toMatchArray(['change' => 'changed', 'a' => '1000', 'b' => '50'])
        ->and($paths['tools.nmap.flags.-sV'])->toMatchArray(['change' => 'removed', 'b' => null])
        ->and($paths['tools.nmap.flags.-A'])->toMatchArray(['change' => 'added', 'a' => null, 'b' => '{"arity":0}'])
        ->and($paths['runtime.actions.whois'])->toMatchArray(['change' => 'removed'])
        ->and(array_keys($paths))->not->toContain('technique_catalog.T2')->not->toContain('meta.profile_id');
    expect((new PolicyDiff)->compare(peDoc(), peDoc()))->toBe(['total' => 0, 'truncated' => false, 'changes' => []]);
});

it('caps the list of changes but still counts them all', function () {
    $a = peDoc();
    $b = peDoc();
    foreach (range(1, 250) as $i) {
        $b->tools->nmap->flags->{'-x'.$i} = (object) ['arity' => 0];
    }

    $diff = (new PolicyDiff)->compare($a, $b);

    expect($diff['total'])->toBe(250)->and($diff['truncated'])->toBeTrue()->and($diff['changes'])->toHaveCount(PolicyDiff::MAX_CHANGES);
});

it('shows only the items of a changed list that the other version lacks', function () {
    $targets = array_map(fn (int $i) => (object) ['type' => 'ip', 'value' => "192.0.2.$i"], range(1, 30));
    $a = (object) ['engagement' => (object) ['allowed_targets' => $targets]];
    $b = (object) ['engagement' => (object) ['allowed_targets' => [...$targets, (object) ['type' => 'domain', 'value' => 'lab.example.test']]]];

    $change = (new PolicyDiff)->compare($a, $b)['changes'][0];

    expect($change['a'])->toBe('no other items')
        ->and($change['b'])->toBe('only here (1): {"type":"domain","value":"lab.example.test"}');
});

it('keeps two long values visibly different when only their ends differ', function () {
    $a = (object) ['engagement' => (object) ['note' => str_repeat('x', 500).'old']];
    $b = (object) ['engagement' => (object) ['note' => str_repeat('x', 500).'new']];

    $change = (new PolicyDiff)->compare($a, $b)['changes'][0];

    expect($change['a'])->toContain('old')->and($change['b'])->toContain('new');
});
