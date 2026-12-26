# Security Concierge

Standalone Go module for repository security scans.

It pins Gitleaks 8.30.1 and OSV-Scanner 2.8.1 in `go.mod`, pins Opengrep 2.2.0 by checksum, runs them through Go Task, and stays free of PowerShell, bash, and Docker so the same jobs can run on Windows and other hosts.

OSV-Scanner checks lockfiles and manifests across ecosystems.

Opengrep looks for risky code. It is not a Go program, so `cmd/opengrep` downloads the pinned release on first use (about 200 MB), checks its checksum and keeps it in your user cache folder. **This module ships no rules.** Point it at rules you have, and check their licence.

## Tasks

From this module directory:

```bash
go tool task secret-scan
go tool task vuln-scan
go tool task code-scan RULES=path/to/rules
go tool task ci
```

- `secret-scan` runs the pinned Gitleaks tool.
- `vuln-scan` runs the pinned OSV-Scanner source scan.
- `code-scan` runs Opengrep with your rules, and fails on any finding.
- `ci` runs the secret and vulnerability scans, in that order. It does not run `code-scan`, which needs rules.

## Adopt in another repo

1. Add this module as a dependency when a release exists:

```bash
go get github.com/behaviorengineering/securityconcierge
```

2. Pin the same tools in the consumer `go.mod`. Go does not inherit another module's `tool` lines.

```bash
go get -tool github.com/go-task/task/v3/cmd/task
go get -tool github.com/zricethezav/gitleaks/v8
go get -tool github.com/google/osv-scanner/v2/cmd/osv-scanner
go get -tool github.com/behaviorengineering/securityconcierge/cmd/opengrep
```

3. Copy the `secret-scan`, `vuln-scan`, `code-scan`, and `ci` tasks from this module's `Taskfile.yml`, or call `github.com/behaviorengineering/securityconcierge/pkg/scan` from Go.
4. On a Windows runner, run `go tool task ci`.

Keep the Gitleaks, OSV-Scanner and Opengrep pins current when those tools publish a new release.

## Licence

Apache 2.0. See [LICENSE](LICENSE).
