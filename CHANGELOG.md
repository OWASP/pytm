# Changelog

All notable changes to pytm are documented in this file.

The format is based on [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/).
This project follows [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html)
in spirit, with one deliberate exception in 1.4.0 (see the BREAKING heading
below).

## [Unreleased]

### BREAKING

- **Modeled boolean attributes are now tri-state (`bool | None = None`).**
  All 41 security control booleans on `Controls` and modeled domain booleans on
  `Actor`, `Asset`, `Lambda`, `Server`, `ExternalEntity`, `Agent`, `LLM`,
  `Process`, `Datastore` (including `isSQL`), `Data`, and `Dataflow` now
  default to `None` (unspecified) instead of `False` or `True`. Structural and
  tool booleans (`Element.inScope`, `Element.is_drawn`, `Dataflow.isResponse`,
  and `TM` options) remain plain `bool`, matching CycloneDX 2.0 TM-BOM
  conventions (`inScope` defaulting to `true`, structural flow flags defaulting
  to `false`, and optional security/control flags omitted when unknown).
  Built-in threat conditions now use `is not True` for missing-control checks
  so unspecified (`None`) and explicitly absent (`False`) controls still fail
  closed identically; custom threat files testing `is False` or `== False` on
  modeled booleans must be updated to `is not True` to match unspecified
  fields.

### Fixed

- **Unset endpoint defaults no longer pollute `model_fields_set` or block later
  encryption-at-rest values on shared `Data`.** `TM.check()` previously copied
  default values (`""`, `-1`, `False`, `{0}`, `[]`) from endpoints that never
  set them onto flows, controls, and stored `Data`. That marked unset fields as
  explicitly set (affecting `model_dump(exclude_unset=True)`) and caused an
  unset intermediate hop to lock `Data.isDestEncryptedAtRest` /
  `isSourceEncryptedAtRest` to `False` before reaching a datastore with
  `controls.isEncryptedAtRest = True`. Only fields explicitly set on an
  endpoint are now propagated.

- **Data on response flows now gets its encryption-at-rest flags from the
  model.** `TM.check()` fills in `Data.isSourceEncryptedAtRest` and
  `Data.isDestEncryptedAtRest` from the source's and sink's
  `controls.isEncryptedAtRest`, but skipped response flows, so data carried
  only on a response always kept the `False` defaults. Threat conditions that
  read these flags (DR01) were evaluated against the wrong values for
  responses.

- **`--describe Assumption` lists the assumption fields.** `Assumption` is
  exported by `pytm` but was missing from the classes `--describe` knows, so
  it exited with "No such class to describe".

- **Loading JSON with an unknown parent boundary raises a clear error.**
  `pytm.load()` and `pytm.loads()` checked the boundary an element points to,
  but a boundary whose `inBoundary` named a boundary that is not in the file
  failed with a bare `KeyError`. It now raises `ValueError`, the same way an
  unknown element boundary, data or dataflow reference does.

## [1.4.1] - 2026-10-31

### BREAKING

- **Threat conditions are now validated against a fixed set of allowed names
  (#362).** A condition referencing a name outside the supported element,
  enum, and safe-builtin set is rejected when the `Threat` is constructed,
  rather than raising `NameError` later during evaluation. Custom threat
  files carrying typos or unsupported names will now fail fast at load time;
  correct the name or drop the condition. Names bound by list and generator
  comprehensions inside a condition remain valid.
- **Removed the unused `SetOfProcesses` element (#364).** It was never used by
  any threat and did not work as a container of processes. Models that
  reference it must drop it.
- **Cyclic boundary parents now raise `ValueError` (#366).** Linking two
  boundaries to each other through `inBoundary` previously made parent
  traversal (and report helpers) loop forever.

### Added

- README section on `tm_skills` (#333, #350).

### Changed

- Package metadata moved to the standard `[project]` keys in `pyproject.toml`,
  readable by pip, uv and Poetry 2 (#331).
- Dependency updates: black (#342), mako (#343), pygments (#345), pytest (#344)
  and Poetry lock refresh (#347).
- Releases are now built and published by a tag-triggered GitHub Actions
  workflow using PyPI Trusted Publishing, with TestPyPI first and an approval
  gate before PyPI.

### Fixed

- `LLM` is now available to threat condition evaluation (#362). Conditions
  referencing `LLM` previously raised `NameError`. No shipped threat uses
  `LLM` in a condition, so this affected only user-authored threats.
- Out-of-scope elements no longer inherit other elements' findings in
  `resolve()` (#338).
- Finding overrides no longer wipe values copied from the threat (#339).
- JSON round trip: `loads()` can now read the output of `dumps()` (#340).
- Boundary names are escaped in Graphviz HTML-like labels, so names containing
  characters such as `>` no longer break DFD output (#360, closes #278).
- `--stale_days` no longer looks for the model under a doubled directory when
  the model is invoked with a path (#368).
- Report templates are read as UTF-8 regardless of the platform's default
  encoding (#372).

### Documentation

- Fixed typos and stale references in the README, report template notes and
  Devbox configuration (#341, #353, #355, #356, #357).

## [1.4.0] - 2026-05-21

### BREAKING

- **Removed `tm.sqlDump()` and the `--sqldump` CLI flag (#295, #301).** Calls to
  `tm.sqlDump(...)` will raise `AttributeError` at runtime. There is no
  drop-in replacement; use `--json` for machine-readable output. This breakage
  is shipped in a minor release on the assumption of no real-world users; if
  this is wrong, please open an issue and we will publish a stub release.

### Added

- New `LLM` element class with eight associated threat definitions covering
  common LLM-specific attack patterns (#316).
- New LLM threat for untrusted tool launch configuration (#329).
- `likelihood` field on `Finding`, propagated from the originating `Threat` and
  overridable per-finding (#318).
- `flows` module providing helpers for declarative `Dataflow` construction
  (#259).
- `Data` object decoding in the JSON decoder, enabling round-trip serialization
  of `Data` instances (#330).
- Devcontainer configuration for VS Code / GitHub Codespaces (#307).
- Devbox setup with Poetry integration (#274, #282, #283, #289).
- Ruff linter configuration alongside Black (#325).
- Google-style docstrings on the `Actor` model entity (#311).
- ROADMAP entries for 2025 and beyond.

### Changed

- Internal element model refactored to Pydantic v2 (#320). The user-facing
  construction API in `tm.py`-style scripts is preserved: `Element(name)`,
  attribute assignment, and `controls.*` access continue to work as before.
  Pydantic v2 (`>=2.10`) is now a hard runtime dependency. Users with
  environments pinned to Pydantic v1 must upgrade.
- Minimum supported Python is now 3.11. Tested against 3.11, 3.12, 3.13, and
  3.14. Python 3.10 and earlier are no longer supported. Python 3.9 reached
  end-of-life in October 2025; 3.10 reaches end-of-life in October 2026.
- Migrated the test suite from `unittest` to `pytest` (#276). Existing
  invocations via `python -m unittest` are replaced by `pytest`; CI scripts
  updated accordingly.
- Upgraded the Docker base image to `python:3.14.4-alpine3.23` (#309).
- Updated Makefile and Dockerfile build pipeline (#321).
- Cleaned up legacy and unused files in the repository (#326).
- CODEOWNERS now defaults a maintainer set on all paths.

### Fixed

- `getInScopeFindings()` regression introduced by the Pydantic refactor (#323).
- `likelihood` regression on resolved findings, with regression tests added
  (#324).
- Findings on assets with `inScope=False` are now correctly suppressed (#312).
- CVSS and response overrides on `Finding` are no longer overwritten during
  threat resolution (#248).
- Various type annotation fixes and minor cleanups (#322).

### Security

- Escaped HTML metacharacters in DOT (Graphviz) output to prevent injection in
  rendered diagrams (#278, #280).

## [1.3.1] - prior

See [git history](https://github.com/OWASP/pytm/commits/v1.3.1) for releases
prior to 1.4.0. Earlier versions did not maintain a CHANGELOG; only 1.4.0 and
later are documented here.

[Unreleased]: https://github.com/OWASP/pytm/compare/v1.4.0...HEAD
[1.4.0]: https://github.com/OWASP/pytm/compare/v1.3.1...v1.4.0
[1.3.1]: https://github.com/OWASP/pytm/releases/tag/v1.3.1
