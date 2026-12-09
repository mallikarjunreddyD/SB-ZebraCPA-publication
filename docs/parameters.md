# ZebraCPA parameter table

| Parameter / Choice | Value Used | Classification | Source / Rationale |
| --- | --- | --- | --- |
| d | 256 | SOURCE_DEFINED | Polynomial degree |
| omega | 60 | SOURCE_DEFINED | Sparse challenge weight |
| p | 1 | SOURCE_DEFINED | Algorithm parameter |
| q | 8380417 | SOURCE_RESOLVED | V-A; resolves even typo in VII-A (R0) |
| q_hat | 2013265921 | SOURCE_DEFINED | Tracking modulus |
| n | 4 | SOURCE_DEFINED | Key output dimension |
| n_hat | 5 | SOURCE_DEFINED | Tracking output dimension |
| m | 8 | SOURCE_DEFINED | Secret dimension |
| m_hat | 10 | SOURCE_DEFINED | Commitment randomness dimension |
| B | 1 | EXPERIMENT_SELECTED | Independent uniform ternary small coefficients (R2) |
| M_rej | 3 | SOURCE_DEFINED | Algorithm 1 density ratio |
| T_a | sqrt(60) | SOURCE_DEFINED | Reported scale |
| T_rs | 60 sqrt(2048) | SOURCE_DEFINED | Reported scale |
| tau_a | 2 | EXPERIMENT_SELECTED | Smallest stable grid pair; correctness calibration |
| tau_rs | 2 | EXPERIMENT_SELECTED | Same calibration; not timing-fitted |
| sigma_a | 15.491933384830 | EXPERIMENT_SELECTED | tau_a T_a, derived |
| sigma_y | 5430.580079512685 | EXPERIMENT_SELECTED | tau_rs T_rs, derived |
| a_i, i>=1 | D_sigma_a conditioned on +/-14 | EXPERIMENT_SELECTED | Allows f_i cutoff; a_0=-sum a_i |
| y | D_sigma_y conditioned on +/-5371 | EXPERIMENT_SELECTED | Allows response plus omega B |
| r_a | D_1 conditioned on +/-12 | EXPERIMENT_SELECTED | Finite packing; z_a in +/-72 |
| Gaussian sampling | Integer proposals; accept exp(-k²/(2 sigma²)) | EXPERIMENT_SELECTED | No clipping; symmetric finite support |
| Challenge | Exactly 60 distinct +/-1 coefficients | SOURCE_DEFINED | Partial Fisher-Yates byte mapping is experiment-selected |
| Challenge XOF | SHAKE256 | EXPERIMENT_SELECTED | ZebraCPA/transcript/v1 |
| Matrix XOF | SHAKE128 | EXPERIMENT_SELECTED | ZebraCPA/matrix/v1; rejection to uniform residues |
| Transcript | u64 LE message length; u32 LE modulus/count/normalized coefficients | EXPERIMENT_SELECTED | E,F,H row-major; no struct hashing |
| Transport | Minimum fixed bits, low bits first; ZCS1 8-byte header | EXPERIMENT_SELECTED | Separate from cryptographic transcript |
| TMatG error dimension | m_hat+N | SOURCE_CORRECTION | Dimensionally valid L-N (R3) |
| Rejection Boolean | true means accepted | SOURCE_CORRECTION | Labelled density-ratio branch (R1) |
| Signing challenge | x-only Algorithms 7/8 | SOURCE_DEFINED | Executable formulation; conflicting alpha/H2 proof excluded |
| Ring sizes | 6,10,20 | EXPERIMENT_SELECTED | Evaluation matrix |
| Message size | 5120 bytes | EXPERIMENT_SELECTED | Exact interpretation of 5 KB |
| Trials | 200 per N | SOURCE_DEFINED | Paper's trial count, adopted by experiment |
| RNG | OS getrandom; explicit SHAKE256 test-only seed mode | EXPERIMENT_SELECTED | ZebraCPA/test-rng/v1 |
| Arithmetic | Reference convolution / twisted radix-2 NTT | EXPERIMENT_SELECTED | Independent contexts for both moduli |
| PRMatG form | Fully expanded uniform matrix | EXPERIMENT_SELECTED | Follow Algorithm 3 over conflicting systematic HMC description (R7) |
| Returned candidates | Full TVer before TSign returns | EXPERIMENT_SELECTED | Restart if any deterministic predicate fails |
