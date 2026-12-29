<!-- Pull requests from outside contributors are not accepted right now. Please open an issue. See CONTRIBUTING.md. -->

## What and why

## How it was checked

<!-- Commands you ran and their results. For driver changes, name the device and OS. -->

## Checklist

- [ ] I read [CONTRIBUTING.md](https://github.com/deja-run/deja/blob/main/CONTRIBUTING.md), and this change does one thing
- [ ] Tests cover the behavior change
- [ ] Docs are up to date, and `CHANGELOG.d/<slug>.md` describes the change (`CHANGELOG.md` is not edited)
- [ ] No secrets, personal data or local home paths
- [ ] These pass locally:

```sh
scripts/changelog-assemble.sh --check
cargo fmt --all -- --check
cargo fetch --locked
cargo clippy --locked --offline --workspace --all-targets --all-features -- -D warnings
cargo test --locked --offline --workspace --all-features
DEJA_BOUNDARIES_ALL_TARGETS=1 cargo test --locked --offline -p deja-cli --test workspace_boundaries --all-features
cargo run --locked --offline --bin deja-repo-check -- --require-clean --check-chart
```
