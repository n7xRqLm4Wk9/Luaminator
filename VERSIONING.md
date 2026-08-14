# Lurith versioning

The runtime version is defined in `lurith/version.py` and mirrored in `pyproject.toml`.

Historical releases used a five-step feature cadence through 4.2.0. Beginning with the measured hardening line, Lurith uses conventional patch increments:

```text
4.2.0 → 4.2.1 → 4.2.2 → 4.2.3
```

- Major/minor components identify the compatibility line.
- Patch releases may contain measured protection, correctness, deployment, or tooling improvements.
- A version is promoted only after its documented release gates pass.
- Packaging-only rebuilds do not silently change the public engine version.

Lurith **4.2.3** is validated against the immutable 4.2.2 baseline and is promoted only after all release checks pass.
