# TxPlane Stable ABI V1

The current release candidate has compatibility ID `7`. The kernel, VM, chain and contract SDK use the same [protocol definitions](../../src/protocol/stable_v1/mod.rs).

* [Wire manifest](wire-manifest.txt) lists the selected family versions, field sizes and limits.
* [Profile vectors](profile-vectors.txt) contain independent reference digests. [Effect vectors](../../test-vectors/effect-stable-v1.vectors) cover successful and invalid inputs.
* [Candidate lock](abi-lock.toml) binds the source inventory, configuration projection, wire manifest and vectors by SHA-256.

Verify a source distribution from its root with Python 3.11 or later.

```sh
python3 -B common/txplane_abi/tests/stable_release.py --self-test
```

After reviewing changes to candidate inputs, regenerate the lock with `--write-candidate --self-test`. A frozen lock cannot be overwritten by this command. See the [ABI change policy](../../docs/ABI-CHANGE-POLICY.md).
