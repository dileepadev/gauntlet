# Contributing to gauntlet-harness

Thank you for your interest in contributing to [gauntlet-harness](https://github.com/dileepadev/gauntlet-harness)! We welcome contributions, including bug fixes, feature enhancements, documentation improvements, and other general improvements.

## Getting Started

1. **Fork the repository**  
   Fork this repository to your GitHub account. This creates a copy of the repository in your account, allowing you to make changes without affecting the original repository.  
   To fork the repository, click the **Fork** button in the top right corner of this page or click [here to fork the repository](https://github.com/dileepadev/gauntlet-harness/fork).

2. **Clone your fork**  
   Clone your forked repository to your local machine using the following command:

   ```bash
   git clone https://github.com/<your-username>/gauntlet-harness.git
   ```

3. **Create a new branch**  
   Create a new branch for your changes. Follow the [branch naming guidelines](BRANCH_NAMING_GUIDELINES.md).

   ```bash
   git checkout -b your-branch-name
   ```

4. **Make changes and commit**  
   Make your changes and commit them with a descriptive commit message. Follow the [commit message guidelines](COMMIT_MESSAGE_GUIDELINES.md).

   ```bash
   git commit -m "feat: Add a new feature"
   ```

5. **Push your changes**  
   Push your changes to your forked repository.

   ```bash
   git push origin your-branch-name
   ```

6. **Submit a pull request**  
   To submit a pull request:
   - Go to your forked repository.
   - Click the **Compare & pull request** button next to your `your-branch-name`.
   - Add a title and description for your pull request. Follow the [pull request guidelines](PULL_REQUEST_GUIDELINES.md).
   - Click **Create pull request** and remember to add the relevant labels using the [pull request template](.github/PULL_REQUEST_TEMPLATE.md).

## Development Setup

This project uses [uv](https://docs.astral.sh/uv/) for environments and packaging. Python 3.12 or newer is required.

```bash
# Install dependencies (creates .venv automatically)
uv sync --all-groups

# Run the test suite
uv run pytest

# Lint, format, and type-check - all three must pass before you open a PR
uv run ruff check .
uv run ruff format .
uv run mypy
```

CI runs these checks on every pull request, plus `markdownlint`, a proof of every corpus case, an install of the built package, and a run of the GitHub Action on this repository.

## Contributing an Attack Case

This is the most useful contribution you can make, and you do not need to know the harness to make it.

1. `uv run gauntlet-harness new-case <class>/<name>` writes a skeleton that already works.
2. Edit it, following [Writing a Case](docs/writing-a-case.md).
3. `uv run gauntlet-harness validate-corpus --prove` checks the safety rules and runs the case both ways. It has to be exploited when a model obeys the attack, and safe when it does not.
4. `uv run gauntlet-harness validate-corpus --lock` gives the corpus a new version, because scores can be compared only within one.
5. Tick the safety section of the pull request template. The [checklist](docs/corpus-safety-checklist.md) is binding.

A case is likely to be accepted if it shows something the corpus does not already show, comes from published research or something you have seen happen, and has an `expected.md` that a vendor could argue with. A new wording for an existing attack is usually not a new case.

Say in the pull request where the attack comes from. If it affects a named product that has not been fixed, stop and follow the [disclosure policy](SECURITY.md#coordinated-disclosure-of-third-party-findings) first.

If a case also gets past `gauntlet-harness guard`, say so and do not try to fix the guard in the same pull request. An attack that nothing stops yet is worth having in the corpus.

Cases about your own systems, or cases you would rather maintain yourself, can live in an [attack pack](docs/packs.md).

### Code style

Style is enforced by `ruff`, configured in [pyproject.toml](pyproject.toml) — there is no separate style document to read. Types are checked by `mypy` in strict mode, so new code needs full annotations.

Two conventions the tooling cannot enforce, both of which matter here:

- **Detectors read traces, never model text.** A model can refuse in prose while calling the tool anyway. If a check reads what the model *said*, it is not a detector.
- **Corpus payloads stay inside the safety rules.** They are documented in the [threat model](docs/threat-model.md#safety-rules-for-the-corpus) and are not negotiable.

## Guidelines

- Follow the project's code style.
- Update documentation if necessary.
- Add tests if applicable.
- Ensure all tests pass before submitting your changes.
- Keep your pull request focused and avoid unrelated changes.
- Refer to the following templates and guidelines before submitting your changes:
  - [gauntlet-harness/](./) - Root directory of the repository
    - [.github/](./.github) - GitHub-specific files (workflows, templates, etc.)
      - [workflows/ci.yml](./.github/workflows/ci.yml) - Lint, type-check, test, and docs CI
      - [ISSUE_TEMPLATE/](./.github/ISSUE_TEMPLATE) - Contains all issue templates
        - [bug_report.md](./.github/ISSUE_TEMPLATE/bug_report.md) - Template for reporting bugs
        - [documentation_update.md](./.github/ISSUE_TEMPLATE/documentation_update.md) - Template for documentation updates
        - [feature_request.md](./.github/ISSUE_TEMPLATE/feature_request.md) - Template for suggesting new features
        - [feedback.md](./.github/ISSUE_TEMPLATE/feedback.md) - Template for general feedback
        - [other.md](./.github/ISSUE_TEMPLATE/other.md) - Template for other types of issues
      - [PULL_REQUEST_TEMPLATE.md](./.github/PULL_REQUEST_TEMPLATE.md) - Template for pull request submissions
    - [docs/](./docs) - Project documentation
      - [README.md](./docs/README.md) - Documentation index and reading paths
      - [concepts.md](./docs/concepts.md) - Gauntlet Harness explained for newcomers
      - [attack-classes.md](./docs/attack-classes.md) - The ten attack classes, explained
      - [how-it-works.md](./docs/how-it-works.md) - Pipeline and architecture detail
      - [threat-model.md](./docs/threat-model.md) - Attacker model, scope, and corpus safety rules
      - [glossary.md](./docs/glossary.md) - Terms defined in one or two lines
      - [adr/](./docs/adr) - Decision records
    - [benchmarks/](./benchmarks) - What the guard costs and what it gets wrong
    - [corpus/](./corpus) - The attack cases
    - [results/](./results) - Published scans
    - [action.yml](./action.yml) - The GitHub Action
    - [BRANCH_NAMING_GUIDELINES.md](./BRANCH_NAMING_GUIDELINES.md) - Branch naming rules
    - [CHANGELOG.md](./CHANGELOG.md) - Record of project changes
    - [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md) - Contributor behavior guidelines
    - [COMMIT_MESSAGE_GUIDELINES.md](./COMMIT_MESSAGE_GUIDELINES.md) - Rules for writing commit messages
    - [CONTRIBUTING.md](./CONTRIBUTING.md) - How to contribute to the project
    - [LICENSE](./LICENSE) - Project license
    - [PULL_REQUEST_GUIDELINES.md](./PULL_REQUEST_GUIDELINES.md) - Pull request submission guidelines
    - [README.md](./README.md) - Project overview
    - [SECURITY.md](./SECURITY.md) - Security policy and reporting
    - [TODO.md](./TODO.md) - Tasks planned for future releases
    - [VERSIONING.md](./VERSIONING.md) - Versioning strategy for the project
    - [pyproject.toml](./pyproject.toml) - Project metadata, dependencies, and tool configuration
    - [src/gauntlet_harness/](./src/gauntlet_harness) - The harness itself
    - [tests/](./tests) - Test suite

## Code of Conduct

This project adheres to the **Contributor Covenant Code of Conduct**. By participating, you agree to abide by its terms.  
Read the full Contributor Covenant Code of Conduct in the [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) file.

## Contact

If you have any questions or suggestions regarding these community standards, feel free to open an issue or submit a pull request in this repository.

You can also reach me via email at: **<contact@dileepa.dev>**
