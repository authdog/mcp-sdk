# Contributing to Authdog MCP SDK

Thank you for your interest in contributing to the Authdog MCP SDK! This document provides guidelines and instructions for contributing to our multi-language project for authenticating [Model Context Protocol](https://modelcontextprotocol.io) servers with Authdog.

## Table of Contents

- [Code of Conduct](#code-of-conduct)
- [Getting Started](#getting-started)
- [Development Setup](#development-setup)
- [Architecture](#architecture)
- [Specifications (Spec Kit)](#specifications-spec-kit)
- [Contributing Guidelines](#contributing-guidelines)
- [Language-Specific Guidelines](#language-specific-guidelines)
- [Testing](#testing)
- [Pull Request Process](#pull-request-process)
- [Release Process](#release-process)

## Code of Conduct

By participating in this project, you agree to abide by our Code of Conduct. Please be respectful and constructive in all interactions.

## Getting Started

1. Fork the repository
2. Clone your fork: `git clone https://github.com/your-username/mcp-sdk.git`
3. Create a new branch: `git checkout -b feature/your-feature-name`
4. Make your changes
5. Test your changes
6. Submit a pull request

## Development Setup

This repository contains MCP authentication SDKs in three programming languages:

- **Node.js / TypeScript SDK** (`/node/`)
- **Go SDK** (`/go/`)
- **Rust SDK** (`/rust/`)

The repository uses [moon](https://moonrepo.dev/) for task orchestration and [proto](https://moonrepo.dev/proto) for toolchain management:

```bash
curl -fsSL https://moonrepo.dev/install/proto.sh | bash
curl -fsSL https://moonrepo.dev/install/moon.sh | bash
proto use
```

## Architecture

Every SDK implements the same small surface so behavior stays consistent across languages:

- **`AuthdogVerifier`** -- constructed with a config (`baseUrl`, optional `timeout`); exposes `verifyToken(accessToken)` which calls `GET /v1/userinfo` with the bearer token and returns an `AuthInfo`.
- **`AuthInfo`** -- the verified identity: `token`, `subject` (user id), `username`, `email`, `scopes`, `expiresAt`, and the raw `user` payload.
- **Errors** -- `AuthdogError` (base), `AuthenticationError` (401 / invalid token), `APIError` (upstream/transport failures).

A verified `AuthInfo` is what your MCP server attaches to the request context and authorizes tool/resource calls against. Keep the public API identical across languages; only idioms (naming case, async style) should differ.

## Specifications (Spec Kit)

Non-trivial changes start as a specification, not a pull request.

- The repository rules are in [`.specify/memory/constitution.md`](./.specify/memory/constitution.md). Read them first; plans must pass its Constitution Check.
- Specs live in `specs/NNN-<purpose>/` (`spec.md`, `plan.md`, `tasks.md`, `research.md`). See [`specs/README.md`](./specs/README.md) for the workflow and the `/speckit-*` skills.
- A multi-wave program folder is named for what its waves accomplish, and its branch uses the same name (for example `001-production-grade-verification`).
- A task is checked only when it is merged and green in CI. Tasks that need accounts or live environments are marked `[OWNER]` and are never assumed done.

### The README is a contract

The Authdog website copies the quick-start / usage block and the "Wiring into an MCP server" section of each language README verbatim into its MCP SDK page, and a test there diffs them against these files. If you change the heading or the code of either section, update the website samples in the same change window (`apps/marketing/components/mcp` in the `platform-next` repository). READMEs must only claim what ships: no registry availability or feature that the code and CI do not back.

## Contributing Guidelines

### General Guidelines

1. **Consistency**: Maintain the same `AuthdogVerifier` / `AuthInfo` surface across all language implementations
2. **Documentation**: Update relevant documentation for any changes
3. **Testing**: Add tests for new features and bug fixes
4. **Code Style**: Follow the established code style for each language
5. **Backward Compatibility**: Ensure changes don't break existing functionality

### Commit Messages

Use clear, descriptive commit messages following conventional commits:

```
feat: add token caching to the verifier
fix: resolve 401 handling in the Go verifier
docs: document MCP server integration
test: add unit tests for AuthInfo mapping
```

### Branch Naming

For work that belongs to a Spec Kit program, use the program folder name as the branch name (for example `001-production-grade-verification`). For everything else, use descriptive branch names with prefixes:

- `feature/` - New features
- `fix/` - Bug fixes
- `docs/` - Documentation updates
- `refactor/` - Code refactoring
- `test/` - Test improvements

## Language-Specific Guidelines

### Node.js / TypeScript SDK

- Use TypeScript for type safety
- Follow ESLint configuration
- Use `vitest` for testing
- Use [Deno](https://deno.com/) as the toolchain: `deno install` for deps and
  `deno run -A npm:<tool>` to run vitest / tsc / eslint (no separate package
  manager)
- Maintain compatibility with Node.js 16+ (the published package targets Node)
- Export types and interfaces; the verifier should satisfy the MCP SDK's `TokenVerifier` interface

### Go SDK

- Follow Go formatting with `gofmt`
- Use `go vet` for code quality
- Write tests using the `testing` package
- Maintain compatibility with Go 1.21+
- Use proper error handling patterns

### Rust SDK

- Follow Rust formatting with `rustfmt`
- Use `clippy` for linting
- Write tests using `cargo test`
- Build with the Rust toolchain pinned in `.prototools`; dependencies resolve
  fresh (no committed lockfile), so the pinned compiler is the supported one
- Use proper error handling with `Result` types

## Testing

### Test Requirements

- All new features must include tests
- Bug fixes must include regression tests
- Maintain or improve test coverage
- Tests should be fast and reliable; mock the `/v1/userinfo` endpoint rather than calling a live Authdog instance

### Running Tests

```bash
moon run <sdk>:test     # e.g. moon run node:test
moon run :test          # all SDKs
```

Per-language test runners:

```bash
cd node && deno run -A npm:vitest run
cd go   && go test ./...
cd rust && cargo test
```

## Pull Request Process

### Before Submitting

1. Ensure all tests pass
2. Update documentation if needed
3. Check code style and formatting
4. Verify backward compatibility
5. Keep the public API consistent with the other SDKs

### Pull Request Template

When creating a pull request, please include:

1. **Description**: Clear description of changes
2. **Type**: Feature, bug fix, documentation, etc.
3. **Testing**: How the changes were tested
4. **Breaking Changes**: Any breaking changes and migration steps
5. **Checklist**: Completed items from the contribution checklist

### Review Process

1. Automated checks must pass (tests, linting, formatting)
2. Code review by maintainers
3. Address feedback and make requested changes
4. Maintainer approval and merge

## Release Process

### Versioning

We follow [Semantic Versioning](https://semver.org/) (SemVer):

- **MAJOR**: Breaking changes
- **MINOR**: New features (backward compatible)
- **PATCH**: Bug fixes (backward compatible)

### Release Checklist

- [ ] All tests pass
- [ ] Documentation updated
- [ ] Version numbers updated across all SDKs
- [ ] Changelog updated
- [ ] Release notes prepared
- [ ] Packages published to respective registries

## Getting Help

- **Issues**: Use GitHub Issues for bug reports and feature requests
- **Discussions**: Use GitHub Discussions for questions and general discussion
- **Documentation**: Check the README files in each language directory

Thank you for contributing to Authdog MCP SDK!
