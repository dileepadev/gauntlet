# Versioning

This project follows a versioning pattern similar to [Semantic Versioning](https://semver.org/) (SemVer) for managing releases.

## Table of Contents

- [Versioning](#versioning)
  - [Table of Contents](#table-of-contents)
  - [Format](#format)
    - [Examples](#examples)
  - [Release Process](#release-process)
    - [Typical Steps](#typical-steps)
    - [Before the first release](#before-the-first-release)
  - [What Else Has a Version](#what-else-has-a-version)
  - [Pre-release Versions](#pre-release-versions)
  - [Viewing Tags \& Differences](#viewing-tags--differences)
  - [Questions or Issues?](#questions-or-issues)

## Format

Version numbers follow the structure:

`MAJOR.MINOR.PATCH`

- **MAJOR** – Incompatible API changes or major breaking updates  
- **MINOR** – Backward-compatible functionality and feature additions  
- **PATCH** – Backward-compatible bug fixes and small improvements

### Examples

| Version | Meaning                          |
| ------- | -------------------------------- |
| `0.1.0` | First public release / early dev |
| `0.1.1` | Bug fix                          |
| `0.2.0` | New non‑breaking feature         |
| `1.0.0` | Official stable release          |
| `1.0.1` | Bug fix after release            |
| `1.1.0` | New feature added                |
| `2.0.0` | Major breaking change            |

## Release Process

All notable changes are documented in the [CHANGELOG.md](CHANGELOG.md) file.

### Typical Steps

1. Complete all features and fixes planned for the release
2. Update the `CHANGELOG.md` with categorized entries:  
   - **Added**, **Changed**, **Fixed**, **Removed**
3. Bump the version number in `pyproject.toml` and in `src/gauntlet_harness/__init__.py`, then run `uv lock`. A test fails if the two differ
4. Commit changes with a version-related message (e.g. `chore: Release v1.2.0`)
5. Tag the release:

   ```bash
   git tag v1.2.0
   git push origin v1.2.0
   ```

6. Publish a GitHub release with the relevant changelog section. That runs `.github/workflows/publish.yml`, which uploads the package to PyPI with trusted publishing, so there is no token to store. A version on PyPI can never be replaced, so build the package and try it in an empty environment first

### Before the first release

- [x] Choose a name that is free on PyPI. `gauntlet` belongs to an unrelated project, so the repository, the package and the command are all `gauntlet-harness`. Check again on the day, because a name is only yours once you publish:

  ```bash
  curl -s -o /dev/null -w '%{http_code}\n' https://pypi.org/pypi/gauntlet-harness/json   # 404 means free
  ```

- [x] Build it, install it in an empty environment, and run `gauntlet-harness demo` there: `uv build`
- [x] Check the `reviewed` date in `corpus/corpus.yaml`. Every report prints it. Reviewed on 29 December 2026 against published MCP attack research and the OWASP lists. [What the corpus does not cover](docs/attack-classes.md#what-the-corpus-holds) came out of that
- [x] Run `gauntlet-harness index results --check`
- [ ] Publish to PyPI, from v0.1.1. v0.1.0 installs from GitHub
- [x] Remove the "not yet released" notes from `README.md` and `docs/ci-integration.md`

## What Else Has a Version

The package version is not the only one, because these change for different reasons:

| | Where | Changes when |
| --- | --- | --- |
| Corpus | `corpus/corpus.yaml` | any case changes. Scores compare only within one version |
| Trace | `trace_version` | the shape of a saved trace changes |
| Results | `report_version` | the shape of `results.json` changes |
| Guard policy and pins | `version` in the file | the format changes |

A release may include a new corpus version without breaking anything. A change to one of the formats that makes old files unreadable is a breaking change.

## Pre-release Versions

For beta or release candidates, we use suffixes:

- `1.2.0-beta.1` – Beta release
- `2.0.0-rc.1` – Release candidate

These versions are intended for testing and may not be fully stable.

## Viewing Tags & Differences

List all version tags:

```bash
git tag
```

View differences between versions:

```bash
git log v1.1.0..v1.2.0
```

## Questions or Issues?

If you have questions about the versioning strategy or encounter version-related problems, feel free to open an issue on the [GitHub repository](https://github.com/dileepadev/gauntlet-harness/issues).
