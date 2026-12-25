# Releasing

Merging never publishes anything. A release is the **Release** workflow, run by
hand from `main`, one package at a time: `node`, `guard`, `rust` or `go`.

## Once, before the first release

1. Own the names: the `@authdog` scope on npm, and `authdog-mcp` on crates.io.
2. Add the repository secrets `NPM_TOKEN` and `CARGO_REGISTRY_TOKEN`. npm needs a
   token for the first publish of a package; afterwards you can switch to
   trusted publishing.
3. Create a `release` environment in the repository settings and add required
   reviewers to it. Without them, anyone with write access can publish.

## Each release

1. Set the version, and add a `## X.Y.Z` section to that package's `CHANGELOG.md`.

   | Package | Version lives in |
   | --- | --- |
   | `node` | `node/package.json` and `node/src/version.ts` (a test compares them) |
   | `guard` | `guard/package.json` |
   | `rust` | `rust/Cargo.toml` |
   | `go` | `go/version.go`, plus the core version required by `go/mcpadapter/go.mod` |

2. Merge, then run the workflow with **dry run** on. It tests, builds the package
   and an SBOM, and attaches both to the run.
3. Run it again with dry run off. It publishes, tags `<package>/vX.Y.Z` and creates
   a GitHub release from the changelog section.

For Go, the tags are the publication. `go/vX.Y.Z` and `go/mcpadapter/vX.Y.Z` are
created together, and the Go module proxy keeps them forever: a bad version can
be retracted but not replaced.

## After the first release of a package

Replace the install-from-source instructions in its README and the status note in
the root README, and update the website samples in the same change window.
