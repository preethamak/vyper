# Release Process

1. Run `uv run python scripts/check_release.py`.
2. Run the complete test, lint, type, and command smoke suites.
3. Commit the release-ready tree.
4. Create and push an annotated tag such as `v0.6.0`.
5. GitHub Actions builds the wheel and source distribution, publishes to PyPI through
   trusted publishing, and attaches the artifacts to a GitHub release.

PyPI's `pypi` environment must be configured for trusted publishing before the first release.
Do not publish from a developer workstation.

## Release checklist

- Verify the intended version is not already published and the exact release
  commit passes source-only and compiler-enabled tests, format, lint, typing,
  release metadata checks and command smoke tests. Record the built wheel and
  sdist checksums before tagging.
- Independently verify PyPI's trusted publisher mapping to the repository owner,
  repository, release workflow filename and pypi environment. Retain existing
  security approvals; do not create a replacement token to bypass them.
- Tag and publish only after the release decision. Confirm the tagged workflow
  validates the intended commit and the PyPI publish job completes. A GitHub
  release artifact alone is not proof of successful PyPI publication.
- Confirm the published version, artifact hashes and PyPI provenance against the
  actual workflow outputs. If either publishing task fails, report the exact
  failure; do not retry an already-published immutable version blindly.
