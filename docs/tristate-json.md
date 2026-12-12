# Explicit vs. Unspecified Properties (Tri-State JSON Transition)

## Background

In `pytm`, most security controls default to `False` (and a few properties carry conservative defaults such as `Datastore.isSQL = True`, `protocol = ""`, or `dstPort = -1`). That default is intentional for threat evaluation: an unmentioned control is treated conservatively as not proven present.

In the default `--json` output, however, every attribute is serialized with its resolved default value. A downstream consumer (an automated threat-modeling pipeline, LLM reviewer, formal analyzer, or diff tool) cannot distinguish between two very different facts:

- **Explicitly `False`:** the design author confirmed a control is absent (for example, `api.controls.checksInputBounds = False` or `mongo = Datastore("Mongo", isSQL=False)`).
- **Unspecified:** the design input never stated whether the control exists (Pydantic filled in the field default).

On a typical model, this collapses hundreds of unset defaults into undifferentiated `false` values — and makes NoSQL datastores or caches appear as `"isSQL": true` when `isSQL` was never set.

## Phase 1 (Implemented): Opt-In `--exclude-unset` JSON Export

Because `pytm` models are Pydantic v2 `BaseModel` subclasses — and `TM.check()` no longer pollutes `model_fields_set` with unset endpoint defaults (#392, #411) — `pytm` already knows at runtime which fields were explicitly set or propagated from explicitly set endpoints.

Use the opt-in `--exclude-unset` flag (or `pytm.dumps(tm, exclude_unset=True)` / `pytm.dump(tm, fp, exclude_unset=True)`):

```bash
python tm.py --json model.json --exclude-unset
```

### Semantics

For modeled objects (`TM`, `Element` subclasses, `Controls`, and `Data`):

- **Key present with `true`:** explicitly enabled (or inherited from an endpoint that explicitly enabled it).
- **Key present with `false`:** explicitly disabled (confirmed absent in the design).
- **Key omitted:** unspecified (left at `pytm`'s default).

Output and rule artifacts (`Finding`, `Threat`) continue to serialize all fields in full, empty `controls` blocks are omitted, and collections mutated in place (such as `element.assumptions.append(...)`, `element.sourceFiles.append(...)`, or inherited `flow.data`) are preserved whenever non-empty.

### Example

Given:

```python
api = Server("API")
api.controls.validatesInput = True
api.controls.checksInputBounds = False

mongo = Datastore("Patient Records DB", storesPII=True)
```

With `--json out.json --exclude-unset`, the serialized elements contain only the stated facts:

```json
{
  "__class__": "Server",
  "name": "API",
  "controls": {
    "validatesInput": true,
    "checksInputBounds": false
  }
}
```

```json
{
  "__class__": "Datastore",
  "name": "Patient Records DB",
  "storesPII": true
}
```

### Round-Trip Guarantee

Passing `--exclude-unset` output back into `pytm.loads()` / `pytm.load()` requires no decoder changes: omitted keys fall back to `pytm`'s normal defaults during threat evaluation while staying absent from `model_fields_set` on the reloaded objects.

## Planned Next Steps

Phase 1 is strictly opt-in and backwards-compatible. Transitioning the rest of `pytm` to first-class tri-state awareness can proceed in small, independent steps:

### Phase 2: Threat-Condition Readiness (Non-Breaking)

Today, **95 of the 115** built-in threat definitions in `pytm/threatlib/threats.json` test boolean flags with `== False` or `is False` rather than `is not True`.

1. **Normalize built-in conditions (`== False` / `is False` → `is not True`):** For plain `bool` fields (`True`/`False`), `x is not True` is behavior-identical today, while ensuring rules still fail closed if a property is ever `None` (unspecified) in the future.
2. **Optional finding provenance:** Using `model_fields_set`, `TM.resolve()` can optionally annotate whether a finding triggered on an explicitly modeled weakness (`False` in `model_fields_set`) versus an unverified/unspecified property — helping reviewers separate confirmed architectural flaws from missing documentation.

### Phase 3: Deprecating All-Defaults JSON and Evaluating Runtime Tri-State

Once downstream tooling adopts `--exclude-unset` and threat rules no longer depend on strict `== False`:

1. **JSON default flip (deprecate full-defaults JSON):** Consider making omitted-unset output the default for `--json` after a deprecation cycle, providing an `--include-defaults` flag for consumers that rely on materialized default keys.
2. **Evaluate runtime `bool | None = None` defaults (breaking):** Optionally allow modeled control/boolean attributes themselves to default to `None` (matching existing `Classification.UNKNOWN`, `DatastoreType.UNKNOWN`, and `Lifetime.UNKNOWN` enums). Because custom user threat libraries may still contain `== False` / `is False`, this step should be gated behind a major release or a compatibility layer during condition evaluation.
