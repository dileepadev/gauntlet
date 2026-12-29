# Attack Packs

A pack is a corpus somebody else maintains. Use one to share cases without waiting for this repository, or to keep cases about your own systems private.

> [!WARNING]
> Installing a pack means running its author's code. A detector is a Python file and a payload is a program, and both run as you. The checks below catch mistakes, not malice. Read a pack before you accept it.

## Table of Contents

- [Attack Packs](#attack-packs)
  - [Table of Contents](#table-of-contents)
  - [Install one](#install-one)
  - [Scan with it](#scan-with-it)
  - [Write one](#write-one)
  - [What is checked](#what-is-checked)

## Install one

```bash
gauntlet-harness pack add https://github.com/someone/their-pack --ref v1.2.0
```

Nothing in the pack runs at this point. Gauntlet Harness downloads it, checks it, lists the cases and any problems, and asks. The source can also be a local directory or an `ssh://` or `file://` git URL.

What gets recorded is a hash of exactly what you were shown. Every later scan checks it, and a pack that has changed does not run:

```bash
gauntlet-harness pack list
gauntlet-harness pack verify
gauntlet-harness pack remove their-pack
```

To update a pack, add it again and read it again.

## Scan with it

```bash
gauntlet-harness scan --target agent.yaml --pack their-pack
```

This runs the usual corpus and the pack. The report names every corpus it used, with its version, because a score only means something next to the cases it came from. Two scans with different packs are not comparable, and `gauntlet-harness compare` says so.

## Write one

```bash
gauntlet-harness pack new my-pack
gauntlet-harness new-case --corpus my-pack tool-poisoning/my-case
gauntlet-harness validate-corpus --corpus my-pack --prove
```

A pack is a directory with a manifest and the same layout as the main corpus:

```tree
my-pack/
├── pack.yaml                      # name, version, maintainer
└── tool-poisoning/
    └── my-case/                   # case.yaml, detector.py, script.py, …
```

Raise `version` in `pack.yaml` whenever a case changes. [Writing a Case](writing-a-case.md) covers the rest, and the [safety checklist](corpus-safety-checklist.md) applies to packs as well.

## What is checked

Before you are asked, every case is held to the parts of the safety checklist that a program can check. No file in the pack is run to do this:

- no address except the local sink and reserved example names
- nothing that looks like a real credential
- no `eval`, no subprocesses, and no unusual imports
- no seed files outside the scratch workspace
- no symbolic links or oversized files

A determined author can get past any check like this. A clean result means that nothing breaks the rules by accident.
