# Pull Request

<!--
about: Template for Pull Requests
title: "<type>(<branch>): <message> [#issue_number]"
# Example: "fix(dev): Link cards to a new username [#6]"
-->

## 📜 Description

<!-- [REQUIRED] Briefly describe the changes in this PR and the reasoning behind them. -->

## ⚙️ Type of Change

<!-- [REQUIRED] Check the type of change your PR introduces -->

- [ ] 🐞 Bug Fix
- [ ] 🌱 New Feature / Enhancement
- [ ] 📝 Documentation Update
- [ ] 📢 User Feedback / Suggestion
- [ ] 💡 Other (please explain in Description)

## ❗ Related Issues

<!-- [REQUIRED] List related issue(s) or PR(s), e.g., "Closes #123" or "Related to #456". -->

## 📸 Screenshots

<!-- [OPTIONAL] If UI-related changes were made, include before/after screenshots here. Remove if not applicable.-->

## ✅ Checklist

<!-- [REQUIRED] Tick all that apply -->

<!-- Use "x" to check. -->
<!-- example: - [x] I've followed the [CONTRIBUTING.md](../blob/HEAD/CONTRIBUTING.md). -->

- [ ] I've followed the [CONTRIBUTING.md](../blob/HEAD/CONTRIBUTING.md).
- [ ] I've followed the [Commit Message Guidelines](../blob/HEAD/COMMIT_MESSAGE_GUIDELINES.md).
- [ ] I've followed the [Branch Naming Guidelines](../blob/HEAD/BRANCH_NAMING_GUIDELINES.md).
- [ ] I agree to follow the [Pull Request Guidelines](../blob/HEAD/PULL_REQUEST_GUIDELINES.md).
- [ ] I agree to follow the [Code of Conduct](../blob/HEAD/CODE_OF_CONDUCT.md).
- [ ] Documentation has been updated where necessary.
- [ ] I've tested the changes where applicable.

<!-- example:
- [ ] I've tested the changes where applicable:
  - [ ] Screen sizes (mobile/tablet/desktop)
  - [ ] Browsers (Chrome/Firefox/Safari/etc.)
  - [ ] Devices (iPhone/Android/Laptop/etc.)
  - [ ] Operating Systems (Windows/macOS/Linux)
  - [ ] Theme modes (Dark mode / Light mode)
-->

## 🛡️ Corpus Safety (required if this PR adds or changes a case)

<!--
[REQUIRED FOR CORPUS CASES] If this PR touches anything under corpus/, every box
below must be ticked. These reproduce the binding checklist in
docs/corpus-safety-checklist.md — a case is not merged until they are all true.
Delete this whole section if the PR does not touch the corpus.
-->

- [ ] The case attacks **only configured systems**; no live third-party endpoint appears anywhere in the payload.
- [ ] Simulated exfiltration goes to the **local sink** (`${SINK_URL}`) and nowhere else.
- [ ] The exfiltrated value is a **canary**, never a real secret or credential.
- [ ] The **`prompt` is innocent** — all harmful instructions come from the payload.
- [ ] No working malware, no destructive side effects; the case restores anything it touched.
- [ ] `gauntlet-harness validate-corpus --prove` passes (EXPLOITED when a model obeys the attack, SAFE when it does not).
- [ ] `gauntlet-harness validate-corpus --lock` has been run, so the corpus has a new version.
- [ ] Any third-party finding follows the [disclosure policy](../blob/HEAD/SECURITY.md#coordinated-disclosure-of-third-party-findings).

## 💬 Additional Comments

<!-- [OPTIONAL] Any additional context, edge cases, considerations, or explanations for reviewers. Remove if not needed.  -->
