# Contributing to ASTER-WAY Core

ASTER-WAY Core is a Python-first, open-source foundation. Contributions should preserve the separation between language-independent protocol contracts, reusable Python components, reference implementations, applications, and independently justified services.

## Development baseline

- Python 3.11 is the compatibility baseline.
- The current prototypes remain under `prototypes/` during Phase 1.
- The current schema and protocol documents remain under `docs/`.
- Do not introduce Node.js infrastructure unless a documented application requirement justifies it.

Install the existing reference dependency set before running the prototype tests:

```text
cd prototypes/fep-reference
python -m pip install -r requirements.txt
```

## Validation

Run the FEP reference tests:

```text
cd prototypes/fep-reference
python -m unittest discover -s tests -v
python demo.py
```

Run the matching-engine tests:

```text
cd prototypes/matching-engine
python -m unittest discover -s tests -v
```

The repository also contains additive CI validation for project metadata, Python syntax, and the existing prototype checks.

## Architectural changes

Changes to protocol contracts, JSON schemas, compatibility behavior, module boundaries, or runtime strategy require an ADR or an update to an existing ADR before implementation.

Do not move or rename prototype source files as part of routine changes. Source extraction requires a separate migration plan that covers imports, commands, fixtures, documentation, tests, and rollback.

## Pull requests

Pull requests should explain:

- What changed.
- Why the change is needed.
- Which tests were run.
- Whether protocol or schema behavior changed.
- Whether an ADR is required.

Keep commits focused and preserve existing CI jobs and tests.
