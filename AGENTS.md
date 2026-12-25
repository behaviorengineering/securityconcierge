# Agents

Go library that runs pinned Gitleaks and OSV-Scanner scans through Go Task. Humans read [README.md](README.md).

## Rules

- MUST keep scanners pinned as `tool` lines in `go.mod`, and MUST NOT call a scanner from PATH, a shell script or Docker in `pkg/` or `Taskfile.yml`.
- MUST change `main` by pull request only.
- MUST run `go tool task lint`, `vet`, `test` and `ci` before asking to merge.
- MUST NOT tag a release by hand: a merge to `main` publishes the next patch release.

Enforcement: the four tasks exit 0, and `grep -rnE 'docker|bash' pkg Taskfile.yml` finds nothing.
Violation: STOP, undo the step, tell the user.

CORRECT: `cmd := exec.CommandContext(ctx, "go", "tool", "gitleaks", "detect")`

PROHIBITED: `cmd := exec.CommandContext(ctx, "bash", "-c", "gitleaks detect")`
