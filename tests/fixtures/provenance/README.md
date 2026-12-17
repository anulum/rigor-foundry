# Signed distribution fixtures

These release files are read as bytes by the offline provenance tests.

- [Sample Project 4.0.0](https://pypi.org/project/sampleproject/4.0.0/)
  provides the source distribution and the
  [PyPI Publish proof](https://pypi.org/integrity/sampleproject/4.0.0/sampleproject-4.0.0.tar.gz/provenance).
- [Build 1.4.4](https://pypi.org/project/build/1.4.4/) provides the wheel.
  The [GitHub SLSA proof](https://github.com/pypa/build/attestations) is the
  DSSE bundle for SHA-256 `8c3f48a6090b39edec1a273d2d57949aaf13723b01e02f9d518396887519f64d`.
- The [Sigstore 4.5.1 wheel](https://pypi.org/project/sigstore/4.5.1/)
  contains the Sigstore Public Good trust root used for both proofs.

- `build-1.4.4-source.pack` holds the Git objects of `pypa/build`'s annotated tag
  `1.4.4` (`cd196bff…`): the tag object, its commit `70666a29…` without parents, the
  tree and the blobs, fetched with `--depth 1`. The release gate's tests rebuild a
  shallow repository from it.
- `build-1.4.4-gh-verification.json.gz` is a `rigor.standards.gh-verification-record.v1`
  of two real runs of `gh attestation verify` (gh 2.107.0, offline with
  `--custom-trusted-root`), on 2026-12-17, against the wheel and the source
  distribution from PyPI, with each run's JSON output.

The upstream distribution archives retain their licences. The gzip files
preserve the exact producer evidence and Sigstore trust root bytes. The tests
pin each distribution, decompressed evidence bundle, decompressed root and
verified statement digest.
