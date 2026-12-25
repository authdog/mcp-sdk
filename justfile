# Authdog MCP SDK — task runner
# Tasks are orchestrated by moon (https://moonrepo.dev) across all language projects.
# Run `just` to see this list.

# Languages with their own moon project
langs := "node go rust"

# Show available recipes
default:
    @just --list

# Install toolchains pinned in .prototools (deno, go, rust, python, ...)
setup:
    proto install

# Install dependencies for all projects
deps:
    moon run :deps

# Build every project
build:
    moon run :build

# Test every project
test:
    moon run :test

# Lint every project
lint:
    moon run :lint

# Run an example server end to end, e.g. `just smoke ./my-server-binary`
smoke *command:
    node examples/smoke.mjs {{command}}

# Run build, test and lint across the whole repo
check: build test lint

# Build a single project, e.g. `just build-one node`
build-one project:
    moon run {{project}}:build

# Test a single project, e.g. `just test-one rust`
test-one project:
    moon run {{project}}:test

# Lint a single project, e.g. `just lint-one go`
lint-one project:
    moon run {{project}}:lint

# Run any moon task for a project, e.g. `just run rust:doc`
run target:
    moon run {{target}}

# Show what moon would run for affected (changed) projects
affected:
    moon run :build --affected

# Format Node sources (other langs expose `fmt` via `just run <lang>:fmt`)
format:
    cd node && deno run -A npm:prettier --write "src/**/*.ts"

# Remove build artifacts and moon cache
clean:
    moon clean
    rm -rf node/dist node/coverage rust/target examples/rust/target

# Print the moon project + task graph
graph:
    moon project-graph
