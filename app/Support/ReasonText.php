<?php

namespace App\Support;

/**
 * English display text for the reason codes of the Scope Enforcer. Display only: the decision, the codes and the
 * Scope Enforcer's own message are never changed; an unknown code falls back to the message the Scope Enforcer sent.
 */
final class ReasonText
{
    private const TEXT = [
        'REQUEST_VALID' => 'The request structure is valid.',
        'TARGET_IN_SCOPE' => 'The target is on the list of allowed targets.',
        'TOOL_ALLOWED' => 'The tool is on the allowed list.',
        'ACTION_ALLOWED' => 'The action is allowed for this tool.',
        'TARGET_TYPE_ALLOWED' => 'The target type is allowed for this action.',
        'PARAMETERS_ALLOWED' => 'The parameters match the allowed rules.',
        'RISK_LOW' => 'The risk level is low.',
        'REQUEST_INVALID' => 'The request is invalid or could not be processed.',
        'TARGET_FORMAT_INVALID' => 'The target format is not recognised.',
        'FORBIDDEN_CHARACTERS' => 'The request contains forbidden characters.',
        'TOO_MANY_PARAMETERS' => 'There are more parameters than allowed.',
        'DECISION_FAIL_CLOSED' => 'The check could not be completed; denied (fail-closed).',
        'NOT_ELIGIBLE' => 'The request is not eligible for automatic permission.',
        'SIGNING_FAILED' => 'The authorization could not be created; denied (fail-closed).',
        'HISTORY_LOG_FAILED' => 'Writing the history failed; denied (fail-closed).',
        'TARGET_OUT_OF_SCOPE' => 'The target is outside the list of allowed targets.',
        'TARGET_UNVERIFIABLE' => 'The target could not be checked against the policy.',
        'TOOL_NOT_ALLOWED' => 'The tool is not on the allowed list.',
        'ACTION_NOT_ALLOWED' => 'The action is not allowed for this tool.',
        'TARGET_TYPE_NOT_ALLOWED' => 'The target type is not allowed for this action.',
        'TOOL_UNVERIFIABLE' => 'The tool could not be checked against the policy.',
        'TOOL_EXPLICITLY_DENIED' => 'The tool is explicitly denied by the policy.',
        'POLICY_UNAVAILABLE' => 'No active policy is available; every request is denied (fail-closed).',
        'TOOL_ALWAYS_DENIED' => 'The policy forbids this tool whatever the parameters.',
        'PARAM_OPTION_UNKNOWN' => 'An option is not recognised.',
        'PARAM_OPTION_FORBIDDEN' => 'An option is forbidden by the policy.',
        'PARAM_OPTION_DUPLICATE' => 'An option is given more than once.',
        'PARAM_VALUE_MISSING' => 'An option is missing its value.',
        'PARAM_VALUE_INVALID' => 'An option value has an invalid format.',
        'PARAM_VALUE_NOT_ALLOWED' => 'An option value is not allowed.',
        'PARAM_VALUE_OVER_LIMIT' => 'An option value is above the allowed limit.',
        'PARAM_POSITIONAL_NOT_ALLOWED' => 'A positional argument is not allowed.',
        'PARAM_REQUIRED_MISSING' => 'A required option is missing.',
        'PARAM_SUBCOMMAND_INVALID' => 'A subcommand is required, must be known and must not be forbidden.',
        'PARAM_TARGET_NOT_LAST' => 'The option that takes the target must be the last parameter.',
        'PARAM_UNVERIFIABLE' => 'The parameters could not be checked against the policy.',
        'PARAM_POSITIONAL_INVALID' => 'A positional argument does not match the allowed rules.',
        'PARAM_REQUIRED_ANY_MISSING' => 'At least one option of a required group must be present.',
    ];

    /** @param array<string, mixed> $item a reason_details or checks entry */
    public static function for(array $item): string
    {
        $code = is_string($item['code'] ?? null) ? $item['code'] : '';

        return self::TEXT[$code] ?? (is_string($item['message'] ?? null) ? $item['message'] : $code);
    }
}
