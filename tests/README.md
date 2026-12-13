# Tests

Phase 1 preserves the existing prototype test locations and adds root project metadata without moving test files.

## Existing suites

FEP reference and publisher tests:

```text
cd prototypes/fep-reference
python -m unittest discover -s tests -v
```

FEP two-participant demonstration:

```text
cd prototypes/fep-reference
python demo.py
```

Matching-engine tests:

```text
cd prototypes/matching-engine
python -m unittest discover -s tests -v
```

The baseline expectation is 17 FEP/reference tests and 10 matching-engine tests. Resource warnings from the existing prototype are reported by the interpreter but do not replace or weaken the tests.

## Phase 1 validation

The additive Phase 1 workflow also checks:

- Root `pyproject.toml` parsing.
- Python syntax compilation for `prototypes/`.
- The existing FEP tests and demonstration.
- The existing matching-engine tests.

No existing test suite is removed, skipped, or replaced.

## Future test boundaries

Later extraction work may introduce unit, contract, integration, and interoperability test directories. That work is outside Phase 1 and must preserve the current suites during migration.
