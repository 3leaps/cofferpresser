# Security

Cofferpresser is experimental (v0.x). Fixes land on `main` and ship in the next
release; earlier releases are not patched.

Report potentially sensitive security issues privately to
[security@3leaps.net](mailto:security@3leaps.net). Include the affected version
or commit, the command and pack involved, and a minimal synthetic reproduction
when available. Do not post private keys, credentials, or private configuration
in public issues.

## Driver containment

`cofferpresser` is designed to execute cryptographic subject drivers as separate
processes with explicit wall-clock timeouts, temporary working directories,
scrubbed environments, and bounded stdout/stderr framing. Process supervision
records abnormal termination and resource exhaustion without linking subject
engines into the coordinator, and is not a general untrusted-code sandbox: run
only drivers you trust on the host.

## Key-material hygiene

Committed test vectors and retained qualification runs must contain public
material only. Private keys are never committed; ephemeral signing or benchmark
keys must be generated strictly in external directories outside any repository
working tree.
