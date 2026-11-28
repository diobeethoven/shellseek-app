<?php

namespace App\Http\Requests;

use App\Http\Requests\Concerns\RejectsUnknownFields;
use Illuminate\Foundation\Http\FormRequest;

/**
 * Edit = new target and/or parameters only. tool and action are not accepted
 * (a different tool or action is a new request). Limits follow the Scope
 * Enforcer contract (<= 20 items, <= 128 chars each, target <= 253); scope
 * itself is never checked here: the Scope Enforcer decides.
 */
class EditPendingActionRequest extends FormRequest
{
    use RejectsUnknownFields;

    public function authorize(): bool
    {
        return true;
    }

    protected function allowedFields(): array
    {
        return ['target', 'parameters', 'parameters_text'];
    }

    /** The plain HTML form sends one parameter per line; JSON clients send `parameters`. */
    protected function prepareForValidation(): void
    {
        if (! $this->has('parameters') && is_string($this->input('parameters_text'))) {
            $lines = preg_split('/\R/', $this->input('parameters_text')) ?: [];
            $this->merge(['parameters' => array_values(array_filter(array_map('trim', $lines), fn ($l) => $l !== ''))]);
        }
    }

    public function rules(): array
    {
        return [
            'target' => ['required', 'string', 'max:253'],
            'parameters' => ['present', 'array', 'list', 'max:20'],
            'parameters.*' => ['required', 'string', 'max:128'],
        ];
    }

    /** @return list<string> */
    public function parameters(): array
    {
        return array_values($this->validated('parameters'));
    }
}
