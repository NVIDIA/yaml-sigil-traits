# AGENTS.md - yaml-sigil-traits

## Maintainer operations

Ordinary repository work does not require the maintainer guide. Before
performing or advising on hosted maintainer operations—authorizing pull-request
tests, merging, activating or synchronizing a coordination line, exceptional
integration, or reverting `main`—read
[`MAINTAINERS.md`](MAINTAINERS.md) completely.

Whenever a workflow or supporting policy changes, update the matching
procedure in `MAINTAINERS.md` in the same change. Keep that runbook concise,
coherent, and aligned with the executable behavior.

Ordinary copied-ref tests require protected equality for `ci.yml` and its
local `ci-trusted.yml` and `ci-candidate.yml` callees. The static router keeps
inactive matrix expressions out of skipped job names. Reviewed maintainer
staging uses a separate main-only route and canonical
`ci-testing/pr-<number>-<head-sha>` refs. Follow `MAINTAINERS.md` for exact-head
admission, the authoritative Linux aggregate, and automatic App reporting.
The reporter must authenticate the original writer, exact source, current
main ancestry and terminal result before its checks-only token can be used.

Use [`CONTRIBUTING.md`](CONTRIBUTING.md) to choose `main` or an advertised
breaking-change coordination base before starting work. Keep compatible and
protected-policy changes on `main`; target the active coordination branch only
for next-line work. A coordination branch never supplies its own CI policy.

Coordination branches are optional, temporary contribution bases. After
promotion and successful validation on `main`, target `main` for subsequent
work unless maintainers advertise a separately activated support line.
Retained recovery refs are closed to contribution intake and routine
synchronization. Follow the
[retirement procedure](MAINTAINERS.md#retire-abandon-or-restart-a-line).

## Local Skill

Use `.agents/skills/yaml-sigil-traits-spec-update/SKILL.md` when updating the
pinned `yaml-sigil-spec` submodule or reconciling trait and DTO vocabulary after
YamlSigil specification changes.

Read `xtask/AGENTS.md` before changing the developer command surface.

## Agent Documentation Standards

Project-local skills exist under `.agents/skills/` and should remain
discoverable by agents working in this repository. Maintain those skills
according to the
[Agent Skills specification](https://agentskills.io/specification), and
maintain this file according to the
[AGENTS.md standard](https://agents.md/). Keep both portable across compatible
agent clients, without assumptions about user-specific paths or session state.

This repository is the standalone home for the `yaml-sigil-traits` crate.

## Commit messages

Use Conventional Commits for every commit. Format the subject as
`<type>(<optional scope>): <description>`, keep it under 72 characters, and
choose the smallest accurate type. Follow the sign-off requirements in
`CONTRIBUTING.md`.

## Scope

Expose the current contract through `yaml_sigil_traits::v1alpha1` and prefer
that namespace in public examples. Keep the unqualified modules and root
exports as the same `v1alpha1` definitions. Preserve trait and DTO identity,
associated key types, object safety, and async bounds across both paths.
The specification identifier is independent of the crate's SemVer. Keep
namespace re-exports explicit and exercise both paths in external-consumer
tests when changing the public surface.

Keep this crate independent from the rest of the YamlSigil Rust implementation.
It may depend on crypto/error crates needed to type public DTOs, but it must not
depend on any crate delivered by the `yaml-sigil-rs` workspace.

The normative specification lives in `yaml-sigil-spec`. This crate mirrors
vocabulary from that spec but does not own it. Ordinary builds, docs.rs builds,
and published crates must not require a local spec checkout.

When the specification pin changes, use the
`.agents/skills/yaml-sigil-traits-spec-update` skill. Keep the update scoped to
this repository's public trait and DTO contract; do not add generated protobuf
dependencies, and do not coordinate downstream implementation updates from this
repo.

## Third-party material and attribution

`THIRD_PARTY_NOTICES.md` is the canonical attribution and redistribution
record for third-party standards material referenced or incorporated by this
crate. The pinned specification retains its complete, separately scoped notice
at `source-spec/THIRD_PARTY_NOTICES.md`; treat that file and the rest of the
submodule as read-only.

When adding or changing third-party material:

- Update the root `THIRD_PARTY_NOTICES.md` in the same change. Record the exact
  source, version, section, copyright holder, applicable copying conditions,
  warranty disclaimer, and patent or other intellectual-property caveat.
- Read the source's own copyright notice and terms. For an RFC, check its
  publication stream and the BCP 78 or IETF Trust terms in effect on its
  publication date. Do not assume that RFC test data, tables, ABNF, or code
  blocks are IETF Code Components or covered by a BSD license.
- Ensure every file or other independently distributed material that mentions
  or references either SEC source identifies it by its full title:
  *Standards for Efficient Cryptography 1 (SEC 1)* or
  *Standards for Efficient Cryptography 2 (SEC 2)*. Use the full title on the
  first source reference in each file; the `SEC 1` and `SEC 2` short forms may
  follow within that file.
- Add a short provenance comment next to copied or derived constants,
  algorithms, encodings, or validation rules. State when identified
  third-party material is not covered by a file's Apache-2.0 declaration.
- Do not add standards text, test vectors, parameter tables, or generated
  specification artifacts to the crate merely because they exist in
  `source-spec/`. Keep normal builds and crate packages independent of the
  submodule.
- Preserve applicable non-endorsement language. Do not present this crate as
  an official publication of, or as affiliated with or endorsed by, a cited
  author, publisher, or standards organization.

Keep these instructions durable and repository-focused. Do not record private
correspondence, reviewer identities, or approval history in repository
documentation. A specification-pin update may leave the Rust contract
unchanged when the imported delta affects attribution only.

## Documentation Style Guide

These rules apply to Markdown files in this trait crate, including README files,
release notes, and documentation that explains the public trait and DTO
contract.
Write like you are explaining the contract to a colleague. Describe the relevant
behavior and whether this crate, the pinned specification, or an implementation
owns it.

Use GitHub Flavored Markdown (GFM), as rendered in GitHub repository views,
unless a file documents a narrower renderer requirement. Rely on GitHub's
generated document outline for navigation.

### Voice And Tone

- Use active voice. Write "`yaml-sigil-traits` defines the public signing
  contract." not "The public signing contract is defined by
  `yaml-sigil-traits`."
- Use second person, `you`, when addressing the reader.
- Use present tense. Write "The trait returns a verification error." not "The
  trait will return a verification error."
- State facts. Do not hedge with "simply," "just," "easily," or "of course."

### Things To Avoid

These patterns make technical documentation harder to read. Remove them during
review.

| Pattern | Problem | Fix |
|---------|---------|-----|
| Unnecessary bold | "This is a **critical** trait bound" on routine instructions. | Reserve bold for UI labels, parameter names, and genuine warnings. |
| Repeated em dashes | "The async trait -- which uses AFIT/RPITIT -- returns a `Send` future." | Use commas or split the sentence. Use em dashes sparingly. |
| Superlatives | "`yaml-sigil-traits` provides a powerful, robust, seamless API." | Say what the trait or DTO represents. |
| Hedge words | "Simply use `<S: AsyncSigner>`." | Write "Use `<S: AsyncSigner>`." |
| Emoji in prose | "Implement `Verifier`." with an emoji prefix. | Do not use emoji in documentation prose. |
| Rhetorical questions | "Want to verify trusted facts?" | State the purpose directly. |

### Formatting Rules

- Never add line breaks inside an *italic* or **bold** span. If you must wrap
  the text, start the formatting again on the next line.
- Never add line breaks inside `[markdown](links)`.
- End every sentence with a period.
- Use `code` formatting for CLI commands, file paths, flags, parameter names,
  crate names, trait names, DTO names, feature names, and literal values.
- Use `shell` code blocks for copyable CLI examples. Do not prefix commands
  with `$`.

  ```shell
  cargo test --all-features
  ```

- Use `text` code blocks for transcripts, log output, and examples that should
  not be copied verbatim.
- Use tables for structured comparisons. Keep tables simple and avoid nested
  formatting.
- Use GitHub Flavored Markdown alert notices for non-normative notes and
  implementation asides when the content benefits from a visible notice label.
  Supported labels are `> [!NOTE]`, `> [!TIP]`, `> [!IMPORTANT]`,
  `> [!WARNING]`, and `> [!CAUTION]`. Use plain Markdown blockquotes (`>`) for
  lower-emphasis asides. Do not use bold callouts or documentation-framework
  components this repository does not use.
- Use itemized bullet lists when the instructions clearly benefit from them.
- Do not number section titles. Write "Implement async signing" not "Step 2:
  Implement async signing."
- Do not use colons in titles. Write "Implement async signing" not "Traits:
  Implement async signing."
- Use colons only to introduce a list. Do not use colons as general-purpose
  punctuation between clauses.

### Repository-Specific Documentation Rules

- Write repository READMEs for human readers. Keep agent workflows and durable
  repository instructions in `AGENTS.md`.
- Use absolute links in READMEs packaged with published crates so the links work
  on crates.io and docs.rs.
- Prefer inline-code `yaml-sigil` in prose. Use “YAML Sigil” when code styling
  reads awkwardly.
- Reserve `YamlSigil` and `YamlSigil.v1alpha1` for code or exact identifiers.
- Usually omit the protocol version. When the version is necessary, write the
  lowercase inline-code form `v1alpha1`.
- Link other crates with inline-code names and absolute crates.io URLs.
- Explain behavior in ordinary language before introducing specification
  terminology.
- Keep documentation centered on public traits, DTOs, errors, feature flags,
  and compatibility guarantees.
- Mirror specification vocabulary when documenting spec-derived terms, but do
  not imply this crate owns the normative specification.
- Use generic trait-bound examples. Do not require any crate delivered by the
  `yaml-sigil-rs` workspace, generated protobuf code, or runtime transport
  dependencies in examples for this crate.

## Commands

Run the complete non-release CI validation sequence from the repository root:

```shell
cargo xtask check
```

`ci` is a visible alias for `check`. Both accept `--only=STEP,...` or
`--exclude=STEP,...`, run selected steps in registry order, and fail at the
first error. Unknown, empty, and conflicting selections are errors. For
example, use `cargo xtask check --only=fmt,clippy,test` during development.

Public-crate compilation, Clippy, tests, and coverage default to all features.
Pass `--features=FEATURE,...` and optionally `--no-default-features` to choose
another feature set; `--all-features` conflicts with either explicit option.
The isolated xtask workspace always receives its own all-feature checks with
`--locked`.

Prepare and validate a locally owned release transaction with the exact
maintainer-selected version:

```shell
cargo xtask release activate --version MAJOR.MINOR.PATCH
cargo xtask release prepare --base-ref refs/heads/main --version VERSION
cargo xtask release check --base-ref refs/heads/main --version VERSION
```

`release activate` prepares only an unpublished `MAJOR.MINOR.PATCH-rc.0`
coordination state from exact clean `origin/main`; follow `MAINTAINERS.md` for
its separate protected-ref transaction. `prepare` requires pinned release-plz
`0.3.169`, the exact clean selected remote-tracking base, and the canonical
`release-plz-manual-VERSION` branch. `check` requires its sole SSH-signed,
DCO-signed commit current with that selected base and verifies the
branch, exact paths, source package, version, changelog, and release-plz
policy. It is credential-free and does not run `release-plz release`. Follow
`RELEASING.md` for the separate maintainer-operated exact-head dry run. These
xtask commands do not publish or use credentials.

`check` runs these commands in order. Before the package-content comparison,
it also validates the manifest's release policy without changing files.

```shell
rumdl check .
cargo fmt --all --check
cargo fmt --manifest-path xtask/Cargo.toml --all --check
cargo package --list --allow-dirty --exclude-lockfile --package yaml-sigil-traits
cargo check --all-targets --all-features
cargo check --locked --manifest-path xtask/Cargo.toml --all-targets --all-features
cargo clippy --all-targets --all-features -- -D warnings
cargo clippy --locked --manifest-path xtask/Cargo.toml --all-targets --all-features -- -D warnings
cargo test --all-features
cargo test --locked --manifest-path xtask/Cargo.toml --all-features
cargo-machete --with-metadata
cargo-deny --all-features check bans licenses sources -D warnings
cargo-deny --manifest-path xtask/Cargo.toml --locked --all-features check bans licenses sources -D warnings
cargo audit
cargo audit --file xtask/Cargo.lock
```

Use exact Rust `1.98.0` to install `rumdl`, cargo-audit `0.22.2`,
cargo-deny `0.20.2`, and cargo-machete `0.9.2` before running the wrapper:

```shell
rustup toolchain install 1.98.0 --component clippy,rustfmt
cargo +1.98.0 install rumdl
cargo +1.98.0 install --locked cargo-audit --version 0.22.2
cargo +1.98.0 install --locked cargo-deny --version 0.20.2
cargo +1.98.0 install --locked cargo-machete --version 0.9.2
test "$(cargo-audit --version)" = "cargo-audit 0.22.2"
test "$(cargo-deny --version)" = "cargo-deny 0.20.2"
```

Cargo Deny reads `deny.toml` for the library graph and `xtask/deny.toml` for the
isolated xtask graph. Both use the same license and source rules. The xtask
profile permits only the listed Windows binding releases to coexist while
transitive requirements still select the older bindings. Each graph reads its
license exceptions from the nearest `deny.exceptions.toml`.
The root check resolves the uncommitted crate graph, while the xtask check uses
its committed lockfile. Both dependency-policy checks use all features,
regardless of the selected public-crate compilation features.

Keep the cargo-audit, cargo-deny, and cargo-machete versions aligned with
hosted CI. The
`--with-metadata` check resolves normal, development, and build dependency
names across all features, but remains an unused-dependency heuristic; retain
the all-target, all-feature Clippy and test checks as the compilation proof.

Treat `cargo xtask check` as the provider-neutral local validation entry point.
Keep its command plan and this exact-command documentation aligned. Do not make
the xtask parse, include, or test configuration owned by a hosted CI provider.
Validate provider-specific workflow syntax and policy with provider-appropriate
tooling instead.

Use `cargo xtask coverage` for public-crate coverage and
`cargo xtask coverage-open` to generate and open a fresh report. Both support
LLVM and Tarpaulin engines; read `xtask/AGENTS.md` for prerequisites, report
paths, and platform behavior. This library has no image, profiling workload,
or MCP commands.

Prefer typed xtasks for Cargo-aware, cross-platform development orchestration.
Before migrating an overlapping Python helper, inspect its callers and propose
the change. Obtain approval before replacing a mature helper or its callers.
Keep Python when its API, data-processing, or testing libraries fit the task.

The only permitted provider-specific xtask namespace is
`cargo xtask github`. Keep it limited to typed, repository-owned GitHub
operations that consolidate release automation. It must not become an
arbitrary `gh api` passthrough or a replacement for actionlint. It must never
parse, embed, snapshot, or validate workflow YAML, triggers, job names,
permissions, secrets, expressions, Action pins, or historical workflow files.
Accept tokens only through environment variables; never log them, serialize
them into fixtures, or pass them as command-line arguments.

The release commands may compare reviewed path names and opaque Git
blob identities across exact commits solely to prove release-policy provenance.
This narrow exception permits no workflow-content parsing, semantic validation,
provider-policy snapshots, or general workflow checks. Keep the required path
set and activation anchor under protected `main`; source trees remain data.

Within GitHub Actions, bind repository selection to GitHub's default
`GITHUB_ACTIONS` and `GITHUB_REPOSITORY` variables and require an exact match
with compiled repository and package policy. Do not use the mutable `CI`
variable as a trust switch. The GitHub release commands are workflow-only.

`cargo xtask check` and every non-`github` command must remain provider-neutral
and credential-free.

Python is permitted here only for the pre-checkout candidate binder, the
checkout-free protected reporter, and their deterministic fixtures. Those
policies must run before candidate materialization or App-token creation, as
applicable, and must not compile candidate-controlled Rust. Every Python file
added or materially changed must begin with comments explaining why Python is
justified at that boundary, then document its inputs, trust assumptions,
outputs, mutations, and fail-closed behavior. Keep it standard-library-only
unless a separately reviewed dependency is demonstrably needed. Use a
provider-neutral Cargo xtask for repository validation or maintenance logic
that does not require this pre-checkout boundary.

Keep
`.github/scripts/check-pull-request-commits.sh` identical across the YamlSigil
repositories. Small host-setup helpers may remain shell when moving them would
add complexity without consolidating policy.

The surviving provider helpers have deliberately narrow roles:

- `report_required_ci.py` binds the complete candidate run, including raw-
  author DCO and the aggregate job's pre-execution policy/base attestation,
  before the App-owned required check and remains byte-identical across the
  YamlSigil repositories.
- `bind-candidate-pr.py` anonymously binds the open pull request, exact
  contribution base, protected current `main`, copied ref, ordered commit
  inventory, and optional canonical main or support release branch before source
  materialization.
- `materialize-candidate.sh` performs anonymous exact-head checkout and rejects
  content filters, candidate-selected submodule URLs, and ancestor Cargo
  configuration before materializing source.
- `check-pull-request-commits.sh` enforces the shared exact-range, linear
  history, and DCO policy across all three YamlSigil repositories.
- `check-release-pr.sh` applies the traits-specific one-commit and exact-path
  boundary before a canonical release candidate can compile its xtask.
- `resolve-source-spec-gitlink.sh` reads one candidate gitlink without loading
  candidate-controlled submodule configuration.
- `remove-preinstalled-aws-tap.sh` performs one bounded macOS host cleanup
  before Rust setup.

Implement release qualification and deterministic release-object reconciliation
in the typed `cargo xtask github release` commands. Do not add Python or shell
helpers for those operations.

Hosted trusted Rust validation exposes formatting, compilation, Clippy, tests,
and dependency checks as independent steps. A scoped
`check --only=package-content` step validates release-manifest policy and the
source inventory. A separate policy job owns Markdown and provider checks.
Trusted macOS and Windows jobs run formatting, package policy, compilation,
Clippy, and tests. Candidate validation keeps fixed tool paths and Cargo
overrides in its terminal phase, with equivalent direct Rust commands and the
standalone package-content comparison. Dependency and policy checks run before
candidate execution. The independent MSRV lane runs only crate and xtask tests.
Keep these workflow mappings aligned by review; the xtask must not inspect
workflow declarations.

Hosted CI runs authoritative Rust `1.98.0` and an independent Rust `1.95.0`
lane on NVIDIA Linux runners. GitHub-hosted macOS and Windows jobs are
advisory.
Copied pull-request candidates receive no credentials, OIDC, protected
environment, cache-save path, or retained artifact. Candidate jobs stage fixed
tools in fresh runner-temporary state, complete static policy checks before
candidate executable work, and leave that executable phase terminal. The local
command does not launch other operating systems. The checkout-free reporter
uses the shared `protected-automation` environment and runs automatically from
protected current `main` after candidate CI. For copied refs, exact-head
`/ok to test` authorization is the sole per-head human test gate; a changed
head requires fresh authorization. Before enabling external contributor
execution, prove that one-human-step flow, the App-owned verdict, and zero
retained output with a controlled canary.

Validate shell scripts under `.github/scripts` with Shuck before landing
changes. Install it from the `shuck-cli` crate and run it from the repository
root:

```shell
cargo install shuck-cli
shuck check .github/scripts
```

ShellCheck is an acceptable fallback:

```shell
shellcheck .github/scripts/check-pull-request-commits.sh
```

Hosted CI runs its pinned ShellCheck Action for these provider-specific scripts.
Keep this validation outside `cargo xtask check`.

Treat every hosted Action `uses:` pin update as a potential
validation-behavior change. Compare the current and candidate immutable SHAs,
including commands, inputs and defaults, runtime, and transitive `uses:`
dependencies. When an update changes provider-neutral validation behavior,
reify that change in the xtask command plan and this exact-command
documentation without making the xtask depend on provider configuration.

The root crate does not commit `Cargo.lock`, so its Cargo checks must work from
a clean checkout without `--locked`.

Static package-content validation is part of the non-release CI sequence. Run
it independently with:

```shell
cargo xtask package-content
```

The command runs this exact list-only Cargo operation:

```shell
cargo package --list --allow-dirty --exclude-lockfile --package yaml-sigil-traits
```

It compares Cargo's source list with
`xtask/package-contents/yaml-sigil-traits.txt`. The committed inventory must be
UTF-8, contain one normalized crate-relative path per line, end with a newline,
and remain bytewise sorted with no blank lines, comments, or duplicates.
`--allow-dirty` permits inspection of a candidate worktree without altering
the contents Cargo selects. `--exclude-lockfile` prevents an ignored root
`Cargo.lock` from changing registry resolution during this list-only check; the
xtask adds Cargo's generated `Cargo.lock` path to the observed set before
comparison. Keep the raw command, generated-path model, committed inventory,
hosted check, and xtask tests aligned whenever package metadata or contents
change.

Full package validation assembles and verifies the archive separately from the
static path-list comparison. Use
`cargo package --allow-dirty` to validate an intentional uncommitted change to
packaged files. After committing, rerun the clean-worktree command below.

Package validation is deliberately separate from the non-release CI sequence:

```shell
cargo package
```

Publish `yaml-sigil-traits` only as a crates.io `.crate` source package. Do not
add a custom publishing wrapper or distribute compiled native executables,
executable WebAssembly, installers, containers, retained CI or build outputs,
GitHub Release assets, or separately generated source archives. Local and
ephemeral compilation remains permitted for validation.

## Async Traits

Async traits use native AFIT/RPITIT with explicit `+ Send` returned-future
bounds and `Send + Sync` super-bounds. They are intentionally not object-safe;
callers should use generic bounds such as `<S: AsyncSigner>`.

`github release rebind-policy` owns the anonymous pre-authority rebind. Pass
`--base-ref`, `--source-root`, `--source-sha`, `--version`, and
`--operation fresh|recover` explicitly. Only current protected `main` supplies
executing policy. Use the shared, tested shell helper for source attachment.
Keep it identical across the two Rust repositories; it changes only selected
local refs.
The per-line JSON inventory excludes itself; compare opaque Git blob IDs,
never workflow contents. Recovery validates historical inventory and retained
protected-base lineage without demanding current-main content.

## Support release dispatch boundary

Support push CI runs the nonpublishing matrix. The publication workflow
runs only on main; its protected-main input helper binds canonical base, exact
source, optional initial version, and operation before source checkout. Every
later authority boundary passes the qualified version explicitly. Keep
`bind-release-invocation.sh` and its focused shell tests identical in the two
Rust repositories. Validate them with Shuck or ShellCheck and actionlint;
provider workflow parsing remains outside the xtask.
