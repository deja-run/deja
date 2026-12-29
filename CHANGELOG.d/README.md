# Changelog fragments

Pull requests with a feature or a fix add a small file here instead of editing
[`CHANGELOG.md`](../CHANGELOG.md), so that parallel pull requests do not conflict.

Name it `CHANGELOG.d/<slug>.md`, for example `CHANGELOG.d/deja-123-short-slug.md`:

```markdown
### Added

- `deja example` shows how an entry looks. A long entry
  goes on in indented lines.

### Fixed

- Another entry. (DEJA-123)
```

- The headings are those of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/): `### Added`, `### Changed`,
  `### Deprecated`, `### Removed`, `### Fixed` and `### Security`. Use only the ones you need, each with at least one
  `- ` entry.
- Nothing else is allowed: no other headings, and no text before the first heading or between the entries.
- Write links to files of the repository relative to this directory, so starting with `../`. The merge removes that
  prefix, except in code.

[`scripts/changelog-assemble.sh`](../scripts/changelog-assemble.sh) works with the fragments:

```sh
scripts/changelog-assemble.sh --check     # validate them; CI runs this on every pull request
scripts/changelog-assemble.sh --preview   # print the merged changelog without changing anything
scripts/changelog-assemble.sh --apply     # at release time: merge them into [Unreleased] and delete them
```

Entries go to the end of their section, in the order of the file names. This file stays.
