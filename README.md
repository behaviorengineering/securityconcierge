# Security Concierge

Standalone Go module for repository security scans. It follows the same pattern as Process Concierge, Runner Concierge, and GitValet: its own behaviorengineering repository, not a Majordomo provider.

It pins Gitleaks 8.30.1 and OSV-Scanner 2.8.1 in `go.mod`, runs them through Go Task, and stays free of PowerShell, bash, and Docker so the same jobs can run on Windows and other hosts.

OSV-Scanner checks lockfiles and manifests across ecosystems.

## Tasks

From this module directory:

```bash
go tool task secret-scan
go tool task vuln-scan
go tool task ci
```

- `secret-scan` runs the pinned Gitleaks tool.
- `vuln-scan` runs the pinned OSV-Scanner source scan.
- `ci` runs both, in that order.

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
```

3. Copy the `secret-scan`, `vuln-scan`, and `ci` tasks from this module's `Taskfile.yml`, or call `github.com/behaviorengineering/securityconcierge/pkg/scan` from Go.
4. On a Windows runner, run `go tool task ci`.

Keep the Gitleaks and OSV-Scanner pins current when those tools publish a new release.
