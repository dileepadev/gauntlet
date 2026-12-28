"""The guard: the corpus, turned from a test into a control.

An MCP proxy that sits in front of a server and enforces a policy on what the
server and the model say to each other. ``docs/guard-design.md`` explains why it
is built this way and what it cannot do; that document came first.

:mod:`~gauntlet.guard.rules`     what each rule is for, and the cases behind it
:mod:`~gauntlet.guard.policy`    the policy file
:mod:`~gauntlet.guard.signals`   recognising text that gives a model orders
:mod:`~gauntlet.guard.session`   what guards on different servers tell each other
:mod:`~gauntlet.guard.pins`      which definitions somebody approved
:mod:`~gauntlet.guard.engine`    every decision, with no I/O
:mod:`~gauntlet.guard.proxy`     every byte of I/O, with no decisions
:mod:`~gauntlet.guard.audit`     the log
"""
