# SHAKE/Keccak dependency
Source: https://github.com/pq-crystals/dilithium
Revision: d35ba3fe5449bee3e6d43e1f296c3ca818bd36be
Files: ref/fips202.c and ref/fips202.h, unchanged; root LICENSE retained.
The upstream license identifies the Keccak code as public domain. File comments
preserve original attribution. No Dilithium signature, keygen, sampling or NTT
implementation is reused. Tests cross-check SHAKE128/256 against Python hashlib.
