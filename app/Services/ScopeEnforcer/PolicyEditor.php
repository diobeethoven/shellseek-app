<?php

namespace App\Services\ScopeEnforcer;

use stdClass;

/**
 * Builds a NEW policy file from an existing stored version by changing a few numbers and switching tools off
 * (the "form editor"). It is a convenience for an admin, not a policy engine:
 *
 *  - only the numeric limits that already exist in the base document can be changed, and only TIGHTENED (a "max"
 *    may not go up, a "min" may not go down); a tool can only be switched OFF (removed from runtime.actions);
 *  - nothing else in the document is touched (it is decoded as objects, so `{}` and `[]` keep their meaning);
 *  - the result is a new file with its own identity (profile id, version, parent, date) that is uploaded as an
 *    INACTIVE version. The Scope Enforcer still validates the schema and the ceiling, and nobody has to trust this
 *    class: it can neither loosen a rule nor activate anything.
 */
final class PolicyEditor
{
    public const CREATED_BY = 'shellseek-form';

    private const JSON_FLAGS = JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION;

    /** Field names that can be edited, and which direction is "tighter". */
    private const MAX_FIELDS = ['allow_max', 'warning_max', 'max_ports', 'warning_max_ports'];

    private const MIN_FIELDS = ['allow_min', 'warning_min'];

    /**
     * @return list<array{key: string, tool: string, flag: string, kind: string, fields: array<string, int|float>}>
     */
    public function editableRules(stdClass $document): array
    {
        $rules = [];
        foreach ($this->objectItems($document->tools ?? null) as $tool => $toolObject) {
            foreach ($this->objectItems($toolObject->flags ?? null) as $flag => $flagObject) {
                foreach (['numeric', 'port_list'] as $kind) {
                    $fields = [];
                    foreach ($this->objectItems($flagObject->{$kind} ?? null) as $name => $value) {
                        if ((in_array($name, self::MAX_FIELDS, true) || in_array($name, self::MIN_FIELDS, true)) && (is_int($value) || is_float($value))) {
                            $fields[$name] = $value;
                        }
                    }
                    if ($fields !== []) {
                        $rules[] = ['key' => self::key((string) $tool, (string) $flag, $kind), 'tool' => (string) $tool, 'flag' => (string) $flag, 'kind' => $kind, 'fields' => $fields];
                    }
                }
            }
        }

        return $rules;
    }

    /** @return list<string> tools that are active (present in runtime.actions) */
    public function activeTools(stdClass $document): array
    {
        return array_map('strval', array_keys($this->objectItems($document->runtime->actions ?? null)));
    }

    /**
     * @param  array{profile_id: string, version: string, description: string}  $identity  the new file's identity
     * @param  array<string, array<string, mixed>>  $numbers  rule key => field => new value (as typed in the form)
     * @param  list<string>  $disableTools  tools to switch off
     * @return array{0: string|null, 1: list<string>} the new file as JSON, or null and the reasons
     */
    public function derive(stdClass $base, string $baseProfile, string $baseVersion, array $identity, array $numbers, array $disableTools, ?string $now = null): array
    {
        $errors = [];
        $doc = json_decode((string) json_encode($base, self::JSON_FLAGS));
        if (! $doc instanceof stdClass || ! ($doc->meta ?? null) instanceof stdClass || ! ($doc->runtime ?? null) instanceof stdClass) {
            return [null, ['The base version does not look like a policy file.']];
        }

        if (preg_match('/\A[a-z0-9][a-z0-9_-]{0,31}\z/', $identity['profile_id']) !== 1 || str_starts_with($identity['profile_id'], 'standard-')) {
            $errors[] = 'The new profile id must be 1-32 characters (a-z, 0-9, _ or -) and must not start with "standard-".';
        }
        if (preg_match('/\A\d{1,3}\.\d{1,3}\.\d{1,3}\z/', $identity['version']) !== 1) {
            $errors[] = 'The new version must look like 1.0.0.';
        }
        if ($identity['profile_id'] === $baseProfile && $identity['version'] === $baseVersion) {
            $errors[] = 'The new profile id and version must differ from the base version.';
        }
        $description = trim($identity['description']);
        if ($description === '' || mb_strlen($description) > 400) {
            $errors[] = 'Describe the change in 1-400 characters.';
        }

        $byKey = [];
        foreach ($this->editableRules($doc) as $rule) {
            $byKey[$rule['key']] = $rule;
        }
        foreach ($numbers as $key => $fields) {
            $rule = $byKey[$key] ?? null;
            if ($rule === null || ! is_array($fields)) {
                $errors[] = 'Unknown rule in the form.';

                continue;
            }
            $this->applyRule($doc, $rule, $fields, $errors);
        }

        foreach ($disableTools as $tool) {
            if (! is_string($tool) || ! property_exists($doc->runtime->actions ?? new stdClass, $tool)) {
                $errors[] = 'Cannot switch off a tool that is not active in the base version.';

                continue;
            }
            unset($doc->runtime->actions->{$tool});
        }
        if ($disableTools !== [] && $this->activeTools($doc) === []) {
            $errors[] = 'At least one tool must stay active.';
        }

        if ($errors !== []) {
            return [null, array_values(array_unique($errors))];
        }

        $doc->meta->profile_id = $identity['profile_id'];
        $doc->meta->policy_version = $identity['version'];
        $doc->meta->description = $description;
        $doc->meta->parent_version = $baseProfile.':'.$baseVersion;
        $doc->meta->created_at = $now ?? gmdate('Y-m-d\TH:i:s\Z');
        $doc->meta->created_by = self::CREATED_BY;

        $json = json_encode($doc, self::JSON_FLAGS);

        return $json === false ? [null, ['The new file could not be encoded.']] : [$json, []];
    }

    /**
     * @param  array{key: string, tool: string, flag: string, kind: string, fields: array<string, int|float>}  $rule
     * @param  array<string, mixed>  $fields
     * @param  list<string>  $errors
     */
    private function applyRule(stdClass $doc, array $rule, array $fields, array &$errors): void
    {
        $target = $doc->tools->{$rule['tool']}->flags->{$rule['flag']}->{$rule['kind']};
        $label = $rule['tool'].' '.$rule['flag'];
        $new = $rule['fields'];

        foreach ($fields as $name => $raw) {
            if (! array_key_exists($name, $rule['fields'])) {
                $errors[] = $label.': unknown field.';

                continue;
            }
            $old = $rule['fields'][$name];
            if (! is_string($raw) && ! is_int($raw) && ! is_float($raw)) {
                $errors[] = $label.' '.$name.': enter a number.';

                continue;
            }
            $raw = is_string($raw) ? trim($raw) : $raw;
            $isMin = in_array($name, self::MIN_FIELDS, true);
            // a maximum that is a whole number stays a whole number; a minimum may be a decimal (the format allows it)
            $wholeOnly = is_int($old) && ! $isMin;
            $pattern = $wholeOnly ? '/\A\d{1,9}\z/' : '/\A\d{1,9}(\.\d{1,6})?\z/';
            if ($raw === '' || ! is_numeric($raw) || preg_match($pattern, (string) $raw) !== 1) {
                $errors[] = $label.' '.$name.': enter a '.($wholeOnly ? 'whole ' : '').'number'.($wholeOnly ? ' from 0 to 999999999' : '').'.';

                continue;
            }
            $value = (is_int($old) && ! str_contains((string) $raw, '.')) ? (int) $raw : (float) $raw;
            $tighter = $isMin ? $value >= $old : $value <= $old;
            if (! $tighter) {
                $errors[] = $label.' '.$name.': the form can only tighten a limit (it is '.$old.'). Upload a file to loosen a rule.';

                continue;
            }
            $new[$name] = $value;
        }

        // warning limits never below the allow limits (max) or above them (min)
        foreach ([['allow_max', 'warning_max'], ['max_ports', 'warning_max_ports']] as [$allow, $warn]) {
            if (isset($new[$allow], $new[$warn]) && $new[$warn] < $new[$allow]) {
                $errors[] = $label.': the WARNING limit cannot be below the ALLOW limit.';
            }
        }
        if (isset($new['allow_min'], $new['warning_min']) && $new['warning_min'] > $new['allow_min']) {
            $errors[] = $label.': the WARNING minimum cannot be above the ALLOW minimum.';
        }

        foreach ($new as $name => $value) {
            $target->{$name} = $value;
        }
    }

    /** @return array<string, mixed> property => value of an object (anything else: nothing) */
    private function objectItems(mixed $value): array
    {
        return $value instanceof stdClass ? get_object_vars($value) : [];
    }

    private static function key(string $tool, string $flag, string $kind): string
    {
        return substr(sha1($tool."\x1f".$flag."\x1f".$kind), 0, 12);
    }
}
