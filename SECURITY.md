# Security

## What this code is

A local test suite. Two processes talk over loopback for about a second. It calls no model, opens no connection beyond loopback and needs no key.

The signing key is derived from a fixed seed written in the source. It exists so the checks have a binding to verify. It is not a real credential, and nothing here is evidence of production key security.

Do not reuse `bench/store.py` or `bench/common.py` as an audit store or a signing scheme in a real system. The README and `TECHNICAL-NOTE.md` list what is not implemented: tamper evidence against someone holding the source, managed keys, trusted time, and operational controls.

## Reporting a problem

If you find a security problem in this code, for example a way a run writes outside its own `artifacts/` directory or listens beyond loopback, please do not open a public issue. Use GitHub's private vulnerability reporting on this repository (Security tab, "Report a vulnerability").

A case where `verify.py` accepts a damaged run is a finding about the suite and not a security problem. Open a normal issue for it, as `CONTRIBUTING.md` describes.
