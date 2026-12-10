# Hermes Desktop Light — portable Windows x64

This repository independently packages the [official Hermes Desktop Light build target](https://github.com/NousResearch/hermes-agent/blob/v1.0.0/apps/desktop/BUILDING.md). It is a distribution pipeline, not a source fork or an official Nous Research release. The Windows executable and ZIP are unsigned. Use only where your organization's application policy permits; do not bypass application controls or install certificates.

See [Releases](https://github.com/joechssn/hermes-desktop-light/releases) for accepted packages and [INSTALL.txt](INSTALL.txt) for installation, configuration, checksum verification, known startup limitations and rollback. The initial target is `v1.0.0` at upstream commit `2e0157dd930767521e3f9ed1a7f61a7b59a0576d`.

## Build a future stable release

1. Check the official GitHub release and [upstream build documentation](https://github.com/NousResearch/hermes-agent/tree/main/apps/desktop) for a published Windows **Light** x64 package. Check the Light feed, not the bundled feed. Prefer a suitable upstream-signed release whose stamp, variant and version can be verified.
2. Choose an official non-draft, non-prerelease tag and verify its peeled commit (`git ls-remote https://github.com/NousResearch/hermes-agent.git 'refs/tags/vX.Y.Z^{}'`). If it is a lightweight tag, verify `refs/tags/vX.Y.Z` instead. Review the new tag's Light build instructions and native startup rules before dispatch.
   The pinned builder also requires an annotated upstream release-claim tag. For v1.0.0 that is `rc.3-v1.0.0`, tag object `6d0397d3560ba4e56b6e2342b20f2f38421b4dc8`. This supplies the immutable build timestamp; the source and app version remain the stable release. Future runs require a unique claim that peels to the requested stable commit, or an explicit verified claim entry in the build script if multiple claims match.
3. In the public repository's Actions tab, run **Windows x64 Desktop Light** on `main`, entering the exact tag and full lowercase commit. Run only on the standard `windows-2025` runner; do not configure larger runners or paid storage. No production settings or credentials belong in workflow inputs. The initial push bootstrap trigger is only for the initial release marker.
4. The workflow pins the checkout, invokes `python scripts/bundles/desktop.py --tag=vX.Y.Z --variant light`, qualifies the unpacked app and runs the native smoke checks using a loopback test endpoint. Upload retention is one day; the publisher rechecks the ZIP and manifest before creating the versioned GitHub Release. It refuses to overwrite an existing release.
5. Compare the released checksum and manifest, verify the Windows client version and intended backend compatibility, and test real reconnect on the approved destination. Keep the previous accepted version and restore it if needed. Do not use bundled updates for this portable build. No automatic polling or update service is configured.

License: upstream Hermes Agent is MIT ([pinned license](https://github.com/NousResearch/hermes-agent/blob/v1.0.0/LICENSE)); upstream and Electron/Chromium notices are shipped with the ZIP.
