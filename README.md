# Security Concierge

Standalone Go module for repository security scans.

It pins Gitleaks 8.30.1 and OSV-Scanner 2.8.1 in `go.mod`, pins Opengrep 2.2.0 and ClamAV 1.5.5 by checksum, runs them through Go Task, and stays free of PowerShell, bash, and Docker so the same jobs can run on Windows and other hosts.

OSV-Scanner checks lockfiles and manifests across ecosystems.

Opengrep looks for risky code. It is not a Go program, so `cmd/opengrep` downloads the pinned release on first use (about 200 MB), checks its checksum and keeps it in your user cache folder. **This module ships no rules.** Point it at rules you have, and check their licence.

ClamAV looks for known viruses in files you downloaded. `cmd/clamav` downloads the pinned release on first use (100 to 215 MB), checks its checksum, and runs it from your user cache folder, so nothing is installed. It updates the virus list (about 110 MB the first time) before each scan, and refuses to scan with a list more than 7 days old.

**No scan proves that a file is safe.** ClamAV only finds viruses that are already known.

## Tasks

From this module directory:

```bash
go tool task secret-scan
go tool task vuln-scan
go tool task code-scan RULES=path/to/rules
go tool task virus-scan SCAN=path/to/file-or-folder
go tool task ci
```

- `secret-scan` runs the pinned Gitleaks tool.
- `vuln-scan` runs the pinned OSV-Scanner source scan.
- `code-scan` runs Opengrep with your rules, and fails on any finding.
- `virus-scan` runs ClamAV on a file or folder. It fails on a virus, and on a file too big to be scanned in full.
- `ci` runs the secret and vulnerability scans, in that order. It does not run `code-scan`, which needs rules, or `virus-scan`, which is for files from elsewhere.

## Scan another folder

`secret-scan`, `vuln-scan` and `code-scan` only check the folder that holds the `Taskfile.yml`. To check code from somewhere else, such as a download, stay in this module directory and give the tools its path:

```bash
go tool gitleaks detect --no-git --redact --no-banner --source path/to/folder
go tool osv-scanner scan source --recursive path/to/folder
go tool opengrep scan --error --config path/to/rules path/to/folder
go tool task virus-scan SCAN=path/to/file-or-folder
```

- `--no-git` makes Gitleaks read the files as they are. Leave it out to check the whole history of a Git repository.
- OSV-Scanner exits with 128 when it finds no lockfile or manifest it can read. That means **nothing was checked**, not that the code is clean.

## Adopt in another repo

1. Add this module as a dependency when a release exists:

```bash
go get github.com/xynova-engineering/securityconcierge
```

2. Pin the same tools in the consumer `go.mod`. Go does not inherit another module's `tool` lines.

```bash
go get -tool github.com/go-task/task/v3/cmd/task
go get -tool github.com/zricethezav/gitleaks/v8
go get -tool github.com/google/osv-scanner/v2/cmd/osv-scanner
go get -tool github.com/xynova-engineering/securityconcierge/cmd/opengrep
go get -tool github.com/xynova-engineering/securityconcierge/cmd/clamav
```

3. Copy the `secret-scan`, `vuln-scan`, `code-scan`, `virus-scan`, and `ci` tasks from this module's `Taskfile.yml`, or call `github.com/xynova-engineering/securityconcierge/pkg/scan` from Go.
4. On a Windows runner, run `go tool task ci`.

Keep the Gitleaks, OSV-Scanner, Opengrep and ClamAV pins current when those tools publish a new release.

## Licence

Apache 2.0. See [LICENSE](LICENSE).
