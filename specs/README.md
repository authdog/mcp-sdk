# Specs

Official [Spec Kit](https://github.com/github/spec-kit) tree. The constitution
and templates live in [`.specify/`](../.specify/); the agent skills
(`/speckit-specify`, `/speckit-plan`, `/speckit-tasks`, ...) live in
[`.claude/skills/`](../.claude/skills/).

Do not add feature plans as flat files at the repository root.

## Numbered features

| Folder | Status | Artifacts |
| --- | --- | --- |
| [001-production-grade-verification](001-production-grade-verification/) | Draft (Wave 0 in progress) | spec, plan, tasks, research |

New product work: `specs/NNN-<purpose>/{spec,plan,tasks,research}.md`. A
multi-wave folder is named for what its waves accomplish, and the branch uses
the same name (constitution principle VI).

## Workflow

1. `/speckit-specify` to write or refine `spec.md`.
2. `/speckit-clarify` (optional) to resolve open questions before planning.
3. `/speckit-plan` to produce `plan.md`; it must pass the Constitution Check.
4. `/speckit-tasks` to produce `tasks.md`.
5. `/speckit-analyze` (optional) for a cross-artifact consistency report.
6. `/speckit-implement` to execute tasks; check a box only when merged and
   green in CI.
7. `/speckit-converge` to append remaining work as new tasks.
