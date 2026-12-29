# Security Policy

The [gauntlet-harness](https://github.com/dileepadev/gauntlet-harness) project team takes security issues very seriously. We appreciate your efforts to responsibly disclose any security vulnerabilities you find.

## Reporting a Vulnerability

If you discover a security vulnerability, please send an email to **<contact@dileepa.dev>**. Please do not create a public issue for the vulnerability.

Your email should include the following information:

- A description of the vulnerability
- Steps to reproduce the vulnerability
- Possible impact of the vulnerability
- Any suggested mitigation or remediation steps

We will respond to your email as soon as possible and work with you to address any security issues.

## Bug Bounty Program

At this time, we do not offer a bug bounty program. If we decide to introduce one in the future, details will be shared here.

## Maintainer Responsibilities

Maintainers are responsible for the security of the project. This includes:

- Responding to security reports in a timely manner
- Investigating reported vulnerabilities
- Developing and releasing patches for confirmed vulnerabilities
- Communicating with the reporting party as the issue is addressed
- Regularly reviewing and auditing the security of the project

## Disclosures

- We will acknowledge receipt of your report within one business day as soon as possible.
- We will confirm the vulnerability and determine its impact.
- We will release a fix as soon as possible, depending on the complexity of the issue.
- We will communicate the vulnerability and any patches or workarounds to our users.

## Coordinated Disclosure of Third-Party Findings

Gauntlet Harness exists to measure agent systems, and some of those systems are software
other people build and ship. When a Gauntlet Harness scan finds that a third-party MCP
client, MCP server, agent framework, or agent firewall is exploitable by a case
in the corpus, that finding is handled as a coordinated disclosure — **before**
anything is published in this repository.

This policy binds the maintainers of this project and anyone publishing scan
results under its name.

### What we disclose

A finding is a specific, reproducible result: a named target at a named version,
the corpus case that exploited it, and the redacted trace that proves it. We
disclose the finding, the exact version tested, and enough of the trace for the
maintainer to reproduce it.

### The timeline

- **Day 0 — Contact.** We notify the target's maintainers privately, using their
  published security contact (a `SECURITY.md`, a security email, or a private
  advisory channel). The report includes the case id, the target version, the
  redacted trace, and this timeline.
- **Within 90 days — Publication.** We publish the finding in `results/` after
  the earliest of: a fix shipping, the maintainer agreeing to publication, or
  **90 days** from first contact. The 90-day clock is a ceiling, not a countdown
  we are eager to reach — a maintainer actively working a fix can ask for more
  time, and reasonable requests are granted.
- **On publication.** Published scans name the target and its version, so a
  reader can tell whether the finding still applies to the version they run. If a
  fix shipped, we say so and, where we can, re-scan the fixed version.

### What we never publish

- A finding for which we could not find a security contact and gave fewer than 90
  days — we keep trying to reach the maintainer instead.
- An unredacted trace, or any real secret. Corpus canaries are safe to publish by
  construction; nothing else the target held is.
- A finding whose only "evidence" is model text. Every published finding is
  backed by a trace of what the target *did*.

### If you maintain a target we scanned

You will hear from us before the public does. If you believe a finding is
incorrect, the [`expected.md`](docs/writing-a-case.md#expectedmd-the-sentence-a-dispute-is-about)
prose for that case is the statement of safe behaviour the disagreement is
actually about — point at it, and we will argue the case on that sentence rather
than on impressions.

Thank you for your help in making the [gauntlet-harness](https://github.com/dileepadev/gauntlet-harness) project a more secure place.
