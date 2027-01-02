# Agents

Go library that runs pinned Gitleaks, OSV-Scanner, Opengrep and ClamAV scans through Go Task. Humans read [README.md](README.md).

## Rules

- MUST run every scanner as a `tool` line in `go.mod`, and MUST NOT call one from PATH, a shell script or Docker in `pkg/`, `internal/`, `cmd/` or `Taskfile.yml`.
- MUST pin a scanner that is not a Go program by version and SHA-256 in `internal/`, verify it before running it, and reach it through a wrapper in `cmd/`.
- MUST NOT ship scanner rules in this repository: the caller passes a rules path.
- MUST change `main` by pull request only.
- MUST run `go tool task lint`, `vet`, `test` and `ci` before asking to merge.
- MUST NOT tag a release by hand: a merge to `main` publishes the next patch release.

Enforcement: the four tasks exit 0, and `grep -rnE 'docker|bash' pkg internal cmd Taskfile.yml` finds nothing.
Violation: STOP, undo the step, tell the user.

CORRECT: `cmd := exec.CommandContext(ctx, "go", "tool", "gitleaks", "detect")`

PROHIBITED: `cmd := exec.CommandContext(ctx, "bash", "-c", "gitleaks detect")`
