```
  BIP: ?
  Layer: Consensus (soft fork)
  Title: The Big Beautiful Curve
  Authors: shocknet-justin <justin@shock.network>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: BSD-2-Clause
  Version: 0.4.2
  Requires: 141, 341, 342, 350
```

## Abstract

This document specifies Schnorr signatures on a 512-bit elliptic curve, nicknamed **The Big Beautiful Curve**, and one new output type that uses them: SegWit version 3 with a 32-byte script hash.

The curve is `y² = x³ + 7` over the integers modulo `p = 2^512 − 314258493`. It is the 512-bit candidate published as Finney-512 in Olaoluwa Osuntokun's [`finneycurves`](https://github.com/Roasbeef/finneycurves) repository.[^finney512] That curve is a candidate, not a finalized standard. This draft separates two milestones: a reviewed consensus specification that can be negotiated now, and activation readiness that requires outside cryptographic review, a consensus implementation, and further benchmarks. Scripts in the new output type run under the Tapscript rules of BIP 342, so timelocks, hashlocks, and multisignature policies work as they do today, with 64-byte keys on the new curve in place of secp256k1 keys.

## Copyright

This document is licensed under the 2-clause BSD license.

## Motivation

Bitcoin signatures use secp256k1. The best published attacks on its discrete logarithm take about `2^128` steps, the square root of the group size, which is why it is described as having 128-bit security.

In early December 2026, speculation circulated that an unpublished classical attack on elliptic-curve discrete logarithms reduces an N-bit curve from N/2 bits of security to N/3 bits, which would leave 256-bit curves like secp256k1 at about 85 bits (`256 / 3`). John D. Cook summarized that speculation and its implications for 256- and 384-bit curves, noting Justin Drake's concurrent warning to large holders.[^cook] No algorithm or proof has been published, and a public review of candidate attack methods found none that reaches that complexity.[^olejnik]

An unpublished rumor is enough reason to design a migration path. It is not enough reason to activate one. The stronger case for this work is that Bitcoin should have a reviewed, implemented, classical-only upgrade ready before a material breakthrough is published—separately from post-quantum proposals.

For illustration only (not cryptanalysis of any published algorithm), if discrete-log cost scaled as `N/k` rather than `N/2`:

| Assumed cost | secp256k1 | Finney-384 | Finney-512 |
|---|---:|---:|---:|
| `N/2` (today's generic bound) | 128 | 192 | 256 |
| `N/3` (rumored) | 85 | 128 | 171 |
| `N/4` | 64 | 96 | 128 |
| `N/5` | 51 | 77 | 102 |

Under that scaling model, Finney-384 at `N/3` only restores the old 128-bit target with no margin, and at `N/4` falls to 96 bits while Finney-512 still meets 128. An unknown attack need not scale linearly with field size or leave `j = 0` / GLV curves unaffected, so this table does not establish a guaranteed security floor; it is a conditional margin argument for preferring 512 bits over 384 despite higher verification cost.

The proposal changes only the curve. Hash functions, the script language, and the signature-digest rules are reused from existing deployed BIPs. Quantum computers are out of scope; this curve gives no protection against them, and defenses against them belong in separate proposals.

## Specification

### Conventions

* `||` is byte-string concatenation, and `x[i:j]` is bytes `i` (inclusive) through `j` (exclusive) of `x`.
* `bytes64(x)` is the 64-byte big-endian encoding of an integer `0 ≤ x < 2^512`.
* `int(b)` is the unsigned integer whose big-endian encoding is `b`.
* Field elements and scalars are 64 bytes.

### Curve

The curve is `y² = x³ + 7` over the integers modulo `p`, with base point `G` of prime order `n`. The cofactor is 1.

* `p = 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed44cbc3`
* `n = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffedd2794cdfcf7475fffe2f922d0c8587e7602d68aa9a8c11986d52c874fa9b077`
* `x(G) = 0x2`
* `y(G) = 0x53bc462c8af1c5d62098452ac975a06c798d8c3dd42a932a2d374c5aad56c4b98fa5d711260d7e512638b64251cf3b6fca419413c12543cbdcc79b77896b4de2`

`p ≡ 3 (mod 4)`, so square roots take one exponentiation. Neither `x = 0` nor `x = 1` is on the curve, so `x = 2` is the smallest valid x-coordinate. `y(G)` is even.

### Keys

A secret key is an integer `d` with `1 ≤ d ≤ n − 1`. Its public key is `bytes64(x(d⋅G))`, 64 bytes. A public key names the curve point with that x-coordinate and an even y-coordinate.

`lift_x(x)` returns that point, or fails:

* Fail if `x ≥ p`.
* Let `c = (x³ + 7) mod p` and `y = c^((p + 1) / 4) mod p`.
* Fail if `y² mod p ≠ c`.
* Return `(x, y)` if `y` is even, otherwise `(x, p − y)`.

A 64-byte string `P` is a valid public key only if `lift_x(int(P))` succeeds.

### Tagged hashes

* `hash512_tag(x) = SHA512(SHA512(tag) || SHA512(tag) || x)`, 64 bytes.
* `hash256_tag(x) = SHA256(SHA256(tag) || SHA256(tag) || x)`, 32 bytes.

`tag` is the UTF-8 encoding of the tag name. Every tag defined here begins with `Finney512/`.

### Signatures

The scheme is BIP 340 with every size doubled and SHA-512 in place of SHA-256. A signature is 128 bytes: `bytes64(x(R)) || bytes64(s)`. The message `m` is a byte string of any length.

To sign `m` with secret key `d` and 64 bytes of auxiliary data `a`:

* Fail if `d` is not in `1..n−1`.
* Let `Q = d⋅G` and `P = bytes64(x(Q))`. Replace `d` with `n − d` if `y(Q)` is odd.
* Let `t` be the byte-wise XOR of `bytes64(d)` and `hash512_Finney512/aux(a)`.
* Let `k' = int(hash512_Finney512/nonce(t || P || m)) mod n`. Fail if `k' = 0`.
* Let `R = k'⋅G`. Let `k = k'` if `y(R)` is even, otherwise `n − k'`.
* Let `e = int(hash512_Finney512/challenge(bytes64(x(R)) || P || m)) mod n`.
* Let `sig = bytes64(x(R)) || bytes64((k + e⋅d) mod n)`.
* Fail if `Verify(P, m, sig)` fails. This catches computation faults that could leak the key.
* Return `sig`.

`a` should be fresh randomness. If none is available, 64 zero bytes may be used, as in BIP 340. As in BIP 340, this standalone deterministic/synthetic nonce construction is **not safe** for multisignature or threshold signing protocols, which require dedicated nonce-exchange protocols (such as MuSig2). Reducing a 512-bit hash modulo `n` adds no meaningful bias, because `2^512 − n` is below `2^257`.

`Verify(P, m, sig)` succeeds only if no step below fails:

* Fail if `P` is not 64 bytes or `sig` is not 128 bytes.
* Let `Q = lift_x(int(P))`. Fail if that fails.
* Let `r = int(sig[0:64])` and `s = int(sig[64:128])`. Fail if `r ≥ p` or `s ≥ n`.
* Let `e = int(hash512_Finney512/challenge(sig[0:64] || P || m)) mod n`.
* Let `R = s⋅G − e⋅Q`.
* Fail if `R` is the point at infinity, if `y(R)` is odd, or if `x(R) ≠ r`.

Individual verification (`Verify`) is authoritative for consensus. Batch verification analogous to BIP 340 is an optional implementation optimization and is left unspecified in this draft.

### Output type

The output is a native SegWit version 3 output with a 32-byte witness program:

* `program = hash256_Finney512/Script(witnessScript)`
* `scriptPubKey = OP_3 0x20 program`, which is `0x53 0x20` followed by the 32 bytes.

Addresses use Bech32m (BIP 350). Witness version 3 is encoded as the character `r`, so mainnet addresses start with `bc1r` and are 62 characters long.

A single-key output is a script output whose script is `<64-byte public key> OP_CHECKSIG`.

Version 3 outputs whose program is not 32 bytes have no meaning under this proposal; they remain unencumbered under BIP 141's unknown witness-program rules, so later soft forks can use them. A version 3 program wrapped in P2SH also has no meaning, and wallets must not create one.

### Spending rules

These rules apply when an input spends a native SegWit version 3 output with a 32-byte witness program (`scriptPubKey` is exactly `0x53 0x20` followed by 32 bytes, not wrapped in P2SH; per BIP 141, `scriptSig` must be empty). Validation must be equivalent to performing these steps in order:

1. **Annex extraction (at most once).** Let `budget` be the serialized size in bytes of the input's **original** witness (including CompactSize prefixes and any annex) plus 50. If the witness has at least two elements and the last element is non-empty with first byte `0x50`, remove it and call it `annex`. Handle `annex` as in BIP 341: the signature digest covers it, and no other rule reads it. Wallets should not include an annex until a soft fork gives it a meaning. *(Note: because there is no control block separating `witnessScript` from annex detection, a `witnessScript` whose first byte is `0x50` / `OP_SUCCESS80` is only parsed as a script if the witness has one element `[witnessScript]` or an explicit annex follows it `[..., witnessScript, annex]`; otherwise `[arg, witnessScript]` treats `witnessScript` as the annex. Wallets must not commit to scripts starting with `0x50`.)*
2. **Script commitment.** Fail if the remaining witness stack is empty. Remove the last element and call it `witnessScript`. Fail if `hash256_Finney512/Script(witnessScript) ≠ program`.
3. **`OP_SUCCESSx` pre-scan.** Scan `witnessScript` for `OP_SUCCESSx` opcodes using BIP 342's parsing rules **before** enforcing initial-stack resource limits (including BIP 342's rules for malformed pushes before vs. after `OP_SUCCESSx`). If an `OP_SUCCESSx` is present, validation succeeds immediately.
4. **Initial stack limits.** With the remaining witness elements as the initial stack, fail if any element exceeds 520 bytes or if the stack has more than 1,000 elements.
5. **Script execution.** Execute `witnessScript` under the Tapscript execution rules of BIP 342 (including `OP_CHECKLOCKTIMEVERIFY`, `OP_CHECKSEQUENCEVERIFY`, `OP_CHECKSIGADD`, consensus `MINIMALIF`, 520-byte stack-element and 1,000-element stack limits, no legacy 10,000-byte script size limit, `OP_CHECKMULTISIG` and `OP_CHECKMULTISIGVERIFY` failing when executed, and exclusion from the legacy 80,000 block-wide sigops limit), with the signature-opcode changes below.
6. **Cleanstack.** Fail if execution fails for any reason, or if the final stack does not contain exactly one element that evaluates to true under `CastToBool()`.

#### Changes to Tapscript

**Public keys.** In `OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, and `OP_CHECKSIGADD`, the public key's byte length determines how it is classified:

| Length | Meaning |
|---|---|
| 0 | Script fails immediately, as in BIP 342 |
| 32, 33, or 65 | Script fails immediately. These are secp256k1 key lengths. |
| 64 | A public key on this curve |
| Any other | An unknown key type (as in BIP 342): empty signatures follow empty-signature rules below; non-empty signatures deduct from the budget and skip cryptographic verification. Reserved for future soft forks. |

Wallets must validate that Finney-512 public keys are exactly 64 bytes and pass `lift_x` before committing them into scripts; a malformed length such as 63 or 66 bytes is treated as an unknown key type and can be satisfied by any non-empty signature with sufficient witness budget.

**Signature opcode evaluation.** Executing `OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, or `OP_CHECKSIGADD` must follow this exact order (so that empty signatures never invoke `lift_x` or consume budget):

1. **Stack arguments.** Pop `pubkey` (top of stack); for `OP_CHECKSIGADD`, also pop `n` and decode it as a `CScriptNum` of at most 4 bytes (failing if `len(n) > 4`; minimal numeric encoding is policy under `SCRIPT_VERIFY_MINIMALDATA`, not consensus); pop `sig`. Fail on stack underflow.
2. **Key-length check.** If `len(pubkey)` is `0`, `32`, `33`, or `65`, fail and terminate script execution immediately (even if `sig` is empty).
3. **Empty signature.** If `sig` is empty (0 bytes), do **not** deduct from `budget` and do **not** call `lift_x` or `Verify`:
   * `OP_CHECKSIGVERIFY`: fail and terminate immediately.
   * `OP_CHECKSIG`: push the empty byte vector (`""`) and continue.
   * `OP_CHECKSIGADD`: push the minimally serialized `CScriptNum` for `n` and continue.
4. **Signature budget.** `sig` is non-empty. Subtract `190` from `budget` (applies to both 64-byte keys and unknown key lengths). If `budget < 0`, fail and terminate immediately (`budget == 0` succeeds).
5. **Cryptographic check (64-byte keys only).** If `len(pubkey) == 64`:
   * If `len(sig) == 128`, let `hash_type = 0x00` and `raw_sig = sig`.
   * Else if `len(sig) == 129`, let `hash_type = sig[128]` and `raw_sig = sig[0:128]`; fail and terminate if `hash_type == 0x00`.
   * Else fail and terminate.
   * Compute `m = digest(hash_type)` (failing if `hash_type` is undefined or `SIGHASH_SINGLE` has no matching output).
   * If `Verify(pubkey, m, raw_sig)` fails (including if `lift_x` fails), **fail and terminate script execution immediately** (a non-empty invalid signature never pushes false, even before `OP_NOT`).
6. **Success push.**
   * `OP_CHECKSIGVERIFY`: push nothing and continue.
   * `OP_CHECKSIG`: push `0x01` and continue.
   * `OP_CHECKSIGADD`: push the minimally serialized `CScriptNum` for `n + 1` and continue.

**Signature digest.** `digest(hash_type) = hash256_Finney512/Sighash(0x00 || SigMsg(hash_type, 1) || ext)`.

`SigMsg` is the BIP 341 function, unchanged. That includes its hash-type rules, its SHA-256 sub-hashes, and its `spend_type` of `2` plus 1 if an annex is present. `ext` is the BIP 342 extension, with the script hash in place of the tapleaf hash:

* `program` (32 bytes).
* `key_version` (1 byte): `0x00`.
* `codesep_pos` (4 bytes, little-endian): the 0-indexed opcode position of the last executed `OP_CODESEPARATOR` (counting opcodes in unexecuted branches, with each multi-byte push counting as one opcode, as in BIP 342), or `0xffffffff` if none was executed.

*Implementation note:* To avoid quadratic hashing under repeated `OP_CODESEPARATOR` executions, implementations should precompute and cache the transaction-wide `SigMsg` sub-hashes (e.g. in `PrecomputedTransactionData`), per-input `program` and `sha_annex`, and `SIGHASH_SINGLE` output hashes lazily (e.g. in `ScriptExecutionData`), matching Bitcoin Core's BIP 341 architecture.

## Rationale

### Why this curve

The curve comes from a published deterministic search that leaves no arbitrary prime-selection constants once the curve family (`y² = x³ + 7`), field size (512 bits), congruence (`p ≡ 7 mod 12`), and twist criteria are fixed. The rule scans `p = 2^512 − c` for increasing `c`, and stops when `p` is prime, `p ≡ 7 (mod 12)`, `y² = x³ + 7` has a 512-bit prime number of points, and the quadratic twist has 3 times a prime number of points. The first value that passes is `c = 314258493`.

It keeps the properties secp256k1 implementations rely on:

* The same equation, `y² = x³ + 7`, and a cofactor of 1.
* Reduction modulo `p` is a multiply by the 29-bit constant `314258493`.
* The same speedup secp256k1 uses: `(x, y) → (β⋅x, y)` equals multiplication by `λ`, which splits a 512-bit scalar into two halves below `2^256`. Here `β = 0x6e2d97a3412465768bd58d01498bca70c46da16f0793456bfcb09cef8d6bd8b7d0a9b41c4bc17716868276084804a246f4d83ff18b017f66924fa0af5853a859` and `λ = 0x7cff05120594f77deddfd9793d9cd4a313b88e2a274a43da68aff4ffd25221d7d0221b22cac5d3bb2afa1d29adb57751b452b1955d9e7cf9aa021a57fcd312bf`. Consensus does not depend on them.
* 512 bits fills eight 64-bit words exactly. NIST P-521 is 521 bits and has no such speedup.

The finneycurves project proves in Lean that `p` and `n` are prime, that the curve has exactly `n` points, and that the embedding degree is `n − 1`, the largest possible value. The embedding degree rules out pairing-based attacks. The project also checks these facts with PARI/GP. Other curves `y² = x³ + b` over the same field have small factors in their group orders, so every public key must be checked to be on this curve. `lift_x` does that.

The project's README says its main curve has had no outside review, and the 512-bit curve is newer than that one. Review by cryptographers outside the project is a precondition for activation.

### Why 512 bits and not 384

The same project's main curve is Finney-384. A 512-bit verification costs 1.8 to 2.0 times as much as a 384-bit one in the project's same-curve benchmarks, and the 384-bit arithmetic code has machine-checked proofs; the 512-bit code does not.

Under the rumored `N/3` model, Finney-384 restores exactly 128 bits with no margin. Under an `N/4` model, it falls to 96 bits while Finney-512 still holds 128. The permanent blockspace premium of 512 over 384 under this construction is only about 12 vBytes per single-key input (361 WU versus about 313 WU). This draft pays the higher verification cost for that security margin. Designing a consensus curve exclusively around today's rumor would be shortsighted; the `N/4` row is why 512 bits is preferred even if the published claim stays at `N/3`.

This curve has the same structure as secp256k1: the same equation and the same kind of endomorphism. It hedges against an attack whose cost grows with the size of the curve. It does not hedge against an attack on that structure itself. Outside review matters more for that reason.

### Why a new witness version

A 64-byte key could be added to Taproot scripts as a new key type, but every Taproot output also has a key path through a secp256k1 key. Even a NUMS internal key becomes spendable if someone can solve its discrete logarithm. A new witness version keeps secp256k1 out of the output entirely.

BIP 360 (Pay-to-Merkle-Root, draft, SegWit version 2) already removes the key path. A depth-zero BIP 360 control block adds only 2 serialized witness bytes and provides MAST and leaf versioning without consuming another SegWit version. While unknown key types in Tapscript `0xc0` can be upgraded by soft fork to enforce 64-byte keys (and must not be deployed before such a soft fork, as `0xc0` treats them as unknown keys), a dedicated leaf version is cleaner for the changed validation budget and secp256k1 key-rejection rules. The case for a separate version 3 is governance and deployment independence—classical-only review and activation without coupling to BIP 360's quantum-motivated design—not a meaningful efficiency win. This draft stays independent for that reason, while recognizing that converging on a BIP 360 leaf version may be the cleaner deployment path if BIP 360 advances first. Version 3 leaves version 2 free for BIP 360 in the meantime.

### Why one output type

A key-hash output in the style of P2WPKH would save 2 bytes per spend compared to the script `<key> OP_CHECKSIG`. One output type keeps the consensus rules to a single path. Every output also looks the same until spent, so single-key and multi-party outputs can't be told apart on chain.

Storing a hash rather than the key is required anyway: a witness program can be at most 40 bytes, and a key on this curve is 64. A side effect is that the key stays hidden until the output is spent.

### Why the hashes stay SHA-256

The concern behind this proposal is the curve, not the hash functions. The witness program, the `SigMsg` sub-hashes, and the final digest are SHA-256, as in Taproot. The signed digest is 32 bytes, as in Taproot. The reference code follows BIP 341's `SigMsg` serialization (with `ext_flag = 1`, `Finney512/Sighash`, and the Finney extension).

That does not make the whole construction "256-bit secure" in every sense. Under conventional assumptions the curve aims at 256-bit discrete-log security; SHA-256 still offers 128-bit collision resistance and 256-bit preimage resistance. The goal of this proposal is to restore at least Bitcoin's historical 128-bit classical target under weaker discrete-log assumptions, not to advertise uniform 256-bit security across every component.

SHA-512 appears only inside the signature scheme. The nonce and challenge must be as wide as a 512-bit scalar.

All tags begin with `Finney512/` so these hashes can't be confused with BIP 340 or BIP 341 hashes. The prefix names the curve rather than the BIP so that it survives any change to the BIP's title.

### Cost

Spending a single-key output takes 197 witness bytes, which is 361 weight units for the whole input. The same construction with 48-byte Finney-384 keys and 96-byte signatures would be about 149 witness bytes / 313 weight units. Taproot key-path spends are 230 weight units; P2WPKH is 272.

| Input | Witness bytes | Input weight | vBytes |
|---|---:|---:|---:|
| Taproot key path | 66 | 230 | 57.5 |
| P2WPKH | 108 | 272 | 68.0 |
| Finney-384, one key (estimated) | 149 | 313 | 78.25 |
| Finney-512, one key | 197 | 361 | 90.25 |

Same-machine measurements on an AMD Ryzen 9 7945HX (Linux x86_64) comparing `libsecp256k1` (C with x86_64 assembly, GCC 15.2 `-O2`) against `finneycurves` (pure Go 1.24.5, no assembly):

| Curve / Implementation | Sign | Parse key | Verify (pre-parsed) | Total verify | vs `libsecp256k1` |
|---|---:|---:|---:|---:|---:|
| `secp256k1` (`libsecp256k1`, C + asm) | 12.4 µs | *(included)* | *(included)* | 26.9 µs | 1.0× |
| `Finney-384` (`finneycurves`, pure Go) | 48.5 µs | 6.5 µs | 77.9 µs | 84.4 µs | 3.1× |
| `Finney-512` (`finneycurves`, pure Go) | 89.8 µs | 13.5 µs | 143.7 µs | 157.2 µs | 5.8× |

`libsecp256k1`'s `schnorrsig_verify` benchmark includes `xonly_pubkey_parse`, so the apples-to-apples total for `finneycurves` is `ParsePublicKey + SchnorrVerify`. These are implementation-specific measurements for pure Go on one x86_64 desktop CPU. They are not a claim about C/assembly performance, ARM, or low-end hardware. A consensus-quality implementation must be benchmarked on those platforms before activation.

BIP 342 starts the budget at witness size plus 50 and charges 50 per non-empty signature check. This proposal keeps the plus-50 allowance and provisionally charges 190 per check. Keeping the allowance at 50 matters: raising it to 190 would give each input nearly a free check and would break a simple `4,000,000 / 190` block bound as input count grows. With plus 50 and a cost of 190, a single-key spend (197 witness bytes, 247 budget) and standard `CHECKSIGADD` multisigs (~195 witness bytes per signer) fit naturally without padding, and the worst-case number of checks in a full block is about 21,050.

On the pure-Go benchmark above (`157.2 µs` vs. `26.9 µs`), strict CPU parity with BIP 342's 50 would require roughly `292` units per check. With a `+50` allowance that would reject a normal single-key spend; raising the allowance to `+95` (still below the 164 WU minimum stripped input cost, preserving the block bound) would let a single-key spend pass at `292` but would still require padding for `CHECKSIGADD` multisigs. At `190` with `+50`, worst-case full-block verification is about 3.31 s single-threaded versus about 2.15 s for BIP 342's ~80,000 secp256k1 checks (+54%). Whether `190` is the right final constant depends on optimized C/assembly implementations and adversarial benchmarks (distinct uncached keys, single huge input defeating input-level parallelism, late-failing invalid blocks, and low-end ARM/x86 hardware), not on this single Go benchmark.

### Lightning

Post-quantum and public-key-concealment designs often focus on dormant UTXOs whose keys never appear on chain. Lightning has a different problem: the counterparty already knows the channel's public keys. Hiding those keys from the blockchain does not protect against a counterparty who can solve discrete logarithms. Channels need actual signature security for their lifetime.

A larger secp256k1-family curve preserves the algebraic properties Lightning and related protocols rely on: adaptor signatures, PTLCs, MuSig-style key aggregation, threshold signing, revocation-key derivation, and commitment-transaction semantics. Many post-quantum signature schemes would need substantially different constructions to recover those capabilities. Preserving Bitcoin's off-chain ECC toolkit is a major reason to keep this upgrade classical and curve-shaped.

Scripts still get `OP_CHECKLOCKTIMEVERIFY`, `OP_CHECKSEQUENCEVERIFY`, and hashlocks under BIP 342. Current Lightning scripts can't be used unchanged: they use `OP_CHECKMULTISIG`, which Tapscript removed, and would need to be rewritten with `OP_CHECKSIGADD`, as Taproot channels already did. No MuSig2 definition, key-derivation standard, or channel-negotiation rules are included here. Migration still needs substantial Lightning protocol work.

### Signing devices and hardware support

Consumer Bitcoin hardware wallets typically use a secure element for PIN and seed protection and sign in firmware on the main processor. Because this curve shares secp256k1's equation and BIP 340's structure, those devices can add support with a firmware update.

Fixed-curve secure elements that sign on-chip, enterprise HSMs, and cloud KMS cannot sign natively without vendor firmware or new silicon. A proposal cannot get minimal SegWit/BIP 340 implementation surface, verifiable curve parameters, and immediate enterprise HSM support at the same time. This draft prioritizes a minimal, auditable consensus change and transparent parameters over near-term compatibility with fixed-curve enterprise hardware.

### Specification readiness vs activation readiness

This draft can be reviewed as a consensus specification now: output type, signature scheme, digest reuse, script rules, and validation budget. Activation is a separate milestone. Activation should wait for outside cryptographic review of the curve parameters, a consensus implementation with tests, and validation-cost measurements on the hardware that actually verifies blocks.

### Out of scope

* Quantum resistance.
* Key aggregation, threshold signing, key derivation, descriptors, and PSBT fields. These are wallet standards and can be written separately.
* The activation mechanism and relay policy.

## Backward compatibility

This is a soft fork. Nodes that don't upgrade treat version 3 outputs under BIP 141's existing unknown witness-program rules (generally anyone-can-spend, aside from BIP 141's false-valued program exception) and keep following the chain. Existing outputs of other types (legacy, P2SH, SegWit v0, and Taproot) are unchanged; any pre-existing native version 3, 32-byte witness programs become subject to these spending rules upon activation. Moving coins to this curve means spending them to a version 3 output after activation. Although wallets that follow BIP 350 can already encode `bc1r` addresses, wallets **must not** send funds to `bc1r` outputs before the soft fork is activated and buried under sufficient confirmations, because pre-activation (or reorged) version 3 outputs are unencumbered under existing consensus rules.

## Reference implementation and test vectors

`bip-big-beautiful-curve/reference.py` implements the curve, signing, verification, the output program, the signature digest, and addresses. Its `sigmsg_prefix` and `sigmsg_input` functions follow BIP 341's `SigMsg` serialization (with `ext_flag = 1`, `Finney512/Sighash`, and the Finney extension). It is written for clarity rather than performance: it does not precompute/cache sighash sub-hashes, execute scripts, or enforce the signature budget. A consensus implementation with full script-interpreter and negative validation vectors is required before this proposal can be considered complete.

`bip-big-beautiful-curve/vectors.json` is generated by that script and contains:

* Signature cases: three valid signatures made with a key whose point has an odd y-coordinate (a 3-byte message, an empty message, and a 140-byte message longer than a SHA-512 block), and seven invalid ones: a flipped byte, `r = p`, `s = n`, a nonce point with odd y, and public keys at `x = 0`, `x = 1`, and `x = p`.
* Spend cases: a single-key spend with hash type `0x00` (a 128-byte signature), the same with `SIGHASH_ANYONECANPAY | SIGHASH_SINGLE` (a 129-byte signature), a single-key spend with an annex (`spend_type = 3` and `sha_annex`), a single-key spend with `SIGHASH_SINGLE`, an annex, and `OP_CODESEPARATOR` at opcode position 0, and a script with a 144-block relative timelock. Each case gives the transaction (with `tx.input.txid` in wire/internal byte order, hashed as given, and `annex` as raw bytes including the `0x50` prefix without the CompactSize length), the script, the program, the address, the digest, and the witness.

The curve parameters are taken from Olaoluwa Osuntokun's [`Roasbeef/finneycurves`](https://github.com/Roasbeef/finneycurves) repository at commit `41a059df945280752bc9578a394bfcdfa5e3d534` ([`secp512k1-candidate.md`](https://github.com/Roasbeef/finneycurves/blob/41a059df945280752bc9578a394bfcdfa5e3d534/docs/wiki/curves/secp512k1-candidate.md)).

## Changelog

* 0.4.2 (2026-12-15): Expanded `vectors.json` coverage (non-symmetric prevout txids with explicit wire byte order, empty and >128-byte signature messages, annex spend, and `SIGHASH_SINGLE` + annex + `OP_CODESEPARATOR`). Specified exact SegWit v3 validation entry point, signature-opcode evaluation order (empty signatures skip `lift_x` and budget), `0x50`/`OP_SUCCESS80` annex interaction, sighash precomputation requirement, multisig nonce warning, non-normative batch-verification status, and pre-activation `bc1r` safety warnings. Tightened BIP 360, curve-selection, and budget-parity rationale.
* 0.4.1 (2026-12-13): Added signing-device and enterprise hardware support tradeoffs to Rationale.
* 0.4.0 (2026-12-11): Fixed the signature budget to keep BIP 342's plus-50 allowance while charging 190 per check. Added the `N/k` security table and the `N/4` case for preferring 512 over 384. Expanded Lightning rationale around counterparty-exposed keys. Clarified SHA-256 security levels, BIP 360 tradeoffs, benchmark scope, and specification-versus-activation readiness.
* 0.3.0 (2026-12-11): Reduced the outputs to one 32-byte script-hash type. Reused BIP 341's signature digest and SHA-256 hashes, keeping SHA-512 only inside the signature scheme. Renamed the tags to `Finney512/`. Rejected secp256k1 key lengths in scripts. Set the signature budget charge at 190 based on same-machine benchmarks against `libsecp256k1`. Added invalid-signature vectors. Cited John D. Cook and `Roasbeef/finneycurves` directly.
* 0.2.0 (2026-12-11): Added script outputs, a signature budget, and batch verification.
* 0.1.0 (2026-12-11): Initial draft.

[^finney512]: Olaoluwa Osuntokun (`Roasbeef`), "512-bit candidate (c = 314,258,493)", `finneycurves`, commit `41a059df945280752bc9578a394bfcdfa5e3d534`, <https://github.com/Roasbeef/finneycurves/blob/41a059df945280752bc9578a394bfcdfa5e3d534/docs/wiki/curves/secp512k1-candidate.md>.
[^cook]: John D. Cook, "Cryptography rumors are getting more specific", 5 December 2026, <https://www.johndcook.com/blog/2026/12/05/dlp-attack/>.
[^olejnik]: "Researcher Finds No Public secp256k1 Attack at 2⁸⁰–2⁸⁵ Complexity", TokenPost, 6 December 2026, <https://www.tokenpost.com/news/technology/70146>.
