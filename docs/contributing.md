# Contributing to SPM

Thank you for your interest in contributing to SPM.

## Contribution Terms

Effective upon publication on 28 November 2026.

By intentionally submitting code, documentation, or other material for inclusion
in SPM, you offer that contribution under **GNU GPL version 3 or, at the
recipient's option, any later version** (`GPL-3.0-or-later`), unless a different
compatible arrangement is expressly agreed in writing and clearly identified.
Third-party materials retain their own applicable licenses and notices.

You retain copyright in your contributions. Submission does not assign ownership
to the maintainer or grant a general right to relicense your contribution under
proprietary terms. These terms replace the project's previous contribution policy
for new submissions; they do not retroactively amend any earlier agreement.

By submitting a contribution, you confirm that:

1. You have the legal right to submit it under the stated license, including any
   necessary employer or third-party authorization.
2. You identify included third-party material and preserve required license,
   copyright, and attribution notices.
3. You do not knowingly submit confidential information, credentials, or personal
   data that you lack permission to publish.

Submissions and related discussions in this public repository may be publicly
accessible and retained in its history. Do not submit confidential material.

Contributions do not automatically create employment, a partnership, a payment
entitlement, or a share in project revenue. Paid tasks and rewards require a
separate written agreement or published reward terms, subject to applicable law.
Acceptance, scheduling, and release decisions remain with the maintainers.

See [LICENSING.md](../LICENSING.md), [FUNDING.md](../FUNDING.md), and
[COMMERCIAL_SUPPORT.md](../COMMERCIAL_SUPPORT.md). Questions may be sent to
[astech.iq@gmail.com](mailto:astech.iq@gmail.com).

## Development Setup

```bash
git clone https://github.com/Aloosh101/Samad-Package-Manager spm
cd spm

# Check the code compiles
cargo check

# Run tests
cargo test --lib

# Build
cargo build --release

# Install locally for testing
sudo cp target/release/spm /usr/local/bin/
sudo cp target/release/spmd /usr/local/bin/
```

## Code Style

- Follow Rust 2021 edition idioms
- Run `cargo clippy --no-deps` before committing
- Keep pure Rust — zero external package manager dependencies
- No unsafe code unless absolutely necessary (with documentation)

## Testing

```bash
# Run all lib tests
cargo test --lib

# Run specific test
cargo test --lib -- test_name

# Full integration test (requires root + bwrap)
sudo cargo test --test integration
```

## Pull Request Checklist

1. `cargo check` — clean
2. `cargo clippy --no-deps` — no warnings
3. `cargo test --lib` — all passing
4. Update relevant docs if changing behavior
5. Add tests for new functionality

## Architecture Notes

- **Thin client**: all CLI commands send JSON over a Unix socket to `spmd`. No command executes package operations directly. See `src/cli/client.rs`.
- **Command definitions**: clap derive structs in `src/cli/args.rs` (~800 lines, 30+ subcommands).
- **Daemon handlers**: all operations are handled in `src/daemon/mod.rs` (~1740 lines, 28+ handlers).
- **Package extraction**: pure Rust parsers in `src/package/extract/` (ar, cpio, deb822, RPM header).
- **Repo management**: `src/config/repos.rs` (~1070 lines) handles CRUD, update, create, sign, publish.
- **Database schema**: SQLite via `src/db/mod.rs` with read/write lock separation.
- **New handlers**: add the action string to the match block in `daemon/mod.rs`, then implement the handler function. Add the CLI variant to `args.rs` and dispatch via `client::send_command()`.

## Versioning

SPM follows [Semantic Versioning](https://semver.org/). The current version is
reflected in `Cargo.toml` (`env!("CARGO_PKG_VERSION")`) and tagged in git for releases.
