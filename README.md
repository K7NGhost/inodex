# inodex

Inodex is a read-only Rust library and command-line tool for inspecting disk
images and filesystems. It lists directories, reads file metadata, extracts
files, and verifies supported image checksums without modifying the source.
It uses native Rust readers with no Sleuth Kit or libewf dependency.

## Supported formats

| Type | Support |
| --- | --- |
| Disk images | Raw, split raw, E01 (EWF v1), AFF/AFD/AFM, VMDK, VHD, VHDX |
| Logical sources | Local directories, L01 evidence, `.inodex` logical acquisitions |
| Partition tables | MBR, extended MBR/EBR, GPT |
| Filesystems | NTFS, FAT12/16/32, exFAT, ext2/3/4, APFS, HFS+/HFSX, UFS1/UFS1b/UFS2, ISO 9660, YAFFS2, QNX6 |

## Features

- File metadata, timestamps, named streams and bounded-memory extraction.
- Single and segmented E01 reads, full verification and raw export.
- NTFS compressed files, security descriptors, deleted-record scanning,
  conservative file recovery, USN records and `$LogFile` restart metadata.
- APFS volume and snapshot selection, plus supported Apple compressed files
  and resource forks.
- BitLocker v2 reads with explicit credentials.
- Logical directory acquisition with content hashes.

Support varies by format and feature. EWF2 (`.Ex01`/`.Lx01`) and AFF4 are not
supported.

See the [API guide](docs/api.md) for library integration and `inodex --help`
for command-line usage.

## Publishing

Publishing a GitHub release runs `.github/workflows/publish.yml`. The workflow
requires the existing Windows and Ubuntu formatting, Clippy and debug/release
tests to pass, checks that the release tag matches `v` plus the Cargo version,
verifies the packaged crate, then publishes it to crates.io.

One-time setup:

1. Create a GitHub Actions environment named `crates-io` in this repository's
   Settings > Environments. If deployment rules are configured, allow release tags.
2. In [inodex's crates.io settings](https://crates.io/crates/inodex/settings),
   add a GitHub Trusted Publisher with these values:

   | Field | Value |
   | --- | --- |
   | Repository owner | `K7NGhost` |
   | Repository name | `inodex` |
   | Workflow filename | `publish.yml` |
   | Environment | `crates-io` |

Authentication uses [crates.io Trusted Publishing](https://crates.io/docs/trusted-publishing)
with a temporary token, so no API token secret needs to be stored in GitHub.

For each release, update `Cargo.toml` and `Cargo.lock` to an unused version,
commit and push, then publish a [GitHub release](https://github.com/K7NGhost/inodex/releases/new)
with the matching tag (for example, `v0.1.4` for version `0.1.4`).

## License

[MIT](LICENSE).
