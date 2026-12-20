# Dependencies of the C++23 replay worker

The worker's own sources are MIT-licensed, like StretchBIT.

## Expat 2.11.0

- Upstream: https://github.com/libexpat/libexpat
- Release: `R_2_11_0` (2026-11-23).
- Commit: `bbdb35e85b68284cb20ad8876c56e9b80175babb`.
- Sources: unmodified files from `expat/lib`, with Git blob verification on retrieval.
- Exact per-file SHA-256: `third_party/expat/upstream.json`.
- Main license: MIT, reproduced in `third_party/expat/COPYING` and source headers.
- `siphash.h`: CC0-1.0, as stated in its preserved header. Keep this notice too.

`config/expat_config.h` is the project's separate Windows static-build configuration.
Only xmlparse/xmlrole/xmltok/xcs/random_rand_s are translation units; platform and
tokenizer include files remain in the pinned source set. Build does not download
dependencies, generate processors, load plugins or run analyzed images.

Expat's DOCTYPE callback rejects DTDs even when encoded in UTF-16/32. External
entity resolution is not enabled. Parsing has independent byte/node/depth limits.
The source build is pinned rather than linked to Python's older Expat DLL.

## Windows and compiler runtime

SHA-256 uses Windows CNG (`bcrypt`). Process/token/job/memory management uses the
Windows APIs. The MSVC build uses static CRT (`/MT`); compiler/SDK/library identities
and exact commands are recorded in `build.json`. AddressSanitizer, when explicitly
requested for a developer build, additionally requires its pinned MSVC runtime DLL;
that diagnostic build is not a redistributable release policy.

## Native independent decoders (observation only)

- Zydis **4.1.1**, `a2278f1d254e492f6a6b39f6cb5d1f5d515659dc`: MIT.
- Zycore, exact Zydis submodule `0b2432ced0884fd152b471d97ecf0258ff4d859f`: MIT.
- Capstone **5.0.9**, `022575848782a4801fd150fdbc927effcbca0864`: BSD-3-Clause
  (`LICENSE.TXT`), with LLVM-derived University of Illinois/NCSA components
  (`LICENSE_LLVM.TXT`). Source-header notices remain intact.

Capstone 6 Alpha11 was visible on 2026-12-12 but is not selected as the stable ABI.
Each dependency has archive SHA-256, Git commit/blob verification and per-file
SHA-256 in `upstream.json`; `dev_tools/decompiler/fetch_native_decoders.py` is an explicit separate
source retrieval step. Build is offline and verifies pins, and does not install
DLLs or packages into the existing Rizin or Python environments.

Both use native C APIs with matching vendored headers and static `/MT` objects,
linked into the C++23 worker. Runtime/header feature checks reject ABI mismatch.
Capstone builds only x86 (32/64), with DETAIL, without DIET, ATT printer or SKIPDATA;
Zydis builds full decoder with AVX512/KNC support, without encoder/formatter.
Other Capstone module declaration headers are required by `cs.c` but their
implementations are not linked. Preserve all license files on redistribution.

## Still not linked

No librz, rz-ghidra, Ghidra, Qt or Python runtime is linked into
`analysis-worker.exe`. Their future integration/license audit remains a separate
milestone. This file does not describe the license composition of the existing
Rizin baseline bundle.
