# crypto-lab-threshold-mldsa

## What It Is

This repository demonstrates the central threshold-signing question for post-quantum cryptography:

- Can multiple parties cooperate to produce a single valid ML-DSA signature?
- Can the verifier remain unchanged and still accept that signature under standard FIPS 204 verification?
- Why is this harder than threshold Schnorr or threshold BLS?

The demo answers them from two directions at once, because no single browser demo can have both halves. The **ML-DSA-65 path** keeps real FIPS 204 parameters and emits a signature the unmodified standard verifier accepts — and pays for it by combining the two additive key shares in one place, so it is split custody rather than threshold signing. The **never-combine path** gives up standard compatibility and real parameters and, in exchange, actually runs a two-party protocol in which the full secret is never assembled: a module-SIS Fiat–Shamir-with-aborts signature at toy dimensions (`n = 64`, `k = l = 2`) with its own verifier, real per-party rejection sampling, and real aborts. You can run it, and you can break it. Both paths are labelled for exactly what they are (see "What's Real and What's Simulated" below). The research direction it draws on:

- **Trilithium** — Dufka, Kravtšenko, Laud, Snetkov, ePrint 2025/675
- **Quorus** — Bienstock, de Castro, Escudero, Polychroniadou, Takahashi, ePrint 2025/1163
- **TOPCOAT** — Snetkov, Vakarjuk, Laud, 2024 two-party HighBits compression approach, targeting pre-standard CRYSTALS-Dilithium rather than FIPS 204 ML-DSA ([Discover Computing 27(1):18](https://doi.org/10.1007/s10791-024-09449-2))
- **Hermine: An Efficient Lattice-based FROST-like Threshold Signature** — Borin, Celi, del Pino, Espitau, Katsumata, Niot, Prest, Takemure, [ePrint 2026/419](https://eprint.iacr.org/2026/419) — supersedes the withdrawn ePrint 2025/871, extending it to two rounds with proactive refresh
- **Unmasking TRaccoon** — del Pino, Katsumata, Niot, Reichle, Takemure, ePrint 2025/849
- **THED** — Park, Passelègue, Stehlé, [ePrint 2026/638](https://eprint.iacr.org/2026/638). Authors claim verification interchangeability with Dilithium/ML-DSA; the NIST level-2 proof of concept reports produced signatures passing reference Dilithium verification (§5.3, p.12). Appendix A.5 (p.16) cites a Dilithium v3.1 base specification, but this does not pin the tested verifier revision. Final FIPS 204 interoperability across ML-DSA parameter sets and message/context handling is not established by those tests. This evidence limit does not establish incompatibility; the demo does not implement THED.
- **Threshold Raccoon** — del Pino, Katsumata, Maller, Mouhartem, Prest, Saarinen, EUROCRYPT 2024

A guided **"Start here — a 5-stop path"** strip sits at the top so a newcomer follows one intuition-building route (additive sharing → why it's hard → walk a round → watch the ideal → sign live) instead of landing on the dense research table first. The live UI includes five exhibits, plus three hands-on teaching widgets layered on top of the honesty framing:

1. Why threshold ML-DSA is harder than classical threshold signatures — with an interactive **"why aborts make it expensive"** micro-demo that runs rounds until one is accepted and counts the coordinated restarts.
2. An **animated step-by-step protocol walkthrough** with fixed SERVER / SHARED CHANNEL / PHONE lanes: as you advance a round, value chips physically travel from the party lanes into the channel — nonce shares into `w`, then `w₁` high bits, the Fiat–Shamir challenge `c`, and the z-shares summing into `z` — with a live infinity-norm accept/reject check. The tiny numbers are computed with genuine toy modular / additive-sharing math (illustrative choreography, real arithmetic), and an on-screen honest caveat notes the two abstractions (`w = y^S + y^P` not `A·y`; challenge applied as a single scalar). Includes an inline glossary of the lattice jargon.
3. Interactive two-party (split-custody) signing, with each step labelled real or illustrative, and **two separate result indicators** — *Signature valid* (green) vs *Distributed-trust enforced* (red) — plus a plain-language bridging sentence spelling out that both cards describe the **same run** (custody achieved, key-non-reconstruction not).
4. A comparison table of the 2024–2026 threshold ML-DSA research landscape, with a glossary for the security column (UC, malicious, identifiable aborts, FHE-based, proactive security, std compat) and footnotes recording where a scheme does *not* verify under an unmodified FIPS 204 verifier.
5. Real-world applications for post-quantum multi-party signing.

Two additional interactive panels make the honesty concrete: a **live additive-share combiner** (click to sum one real key byte's two shares mod 256) and an **escrow-vs-never-combine contrast experiment**. The escrow view shows the full-key buffer light up red when combined. The never-combine view **executes a real two-party protocol** at toy lattice parameters:

- Each party samples its own secret share `s^i` and publishes only `t^i = A·s^i`. The sum `s = s^S + s^P` is never formed by anyone — each share lives in a closure the other party and the page cannot read, so the guarantee is structural rather than a promise in a comment.
- Signing runs for real: nonces, commitments `w^i = A·y^i`, a SHAKE256 Fiat–Shamir challenge via `SampleInBall`, per-party rejection sampling against `‖z^i‖∞ < γ₁ − β`, and genuine coordinated aborts (mean 2.72 attempts per signature, measured over 20,000 runs on 15 November 2026; the toy parameters predict 1/0.3671 = 2.72).
- A verifier written for this scheme recomputes `A·z − c·t`, re-derives the challenge, and checks `‖z‖∞ < 2(γ₁ − β)`. Its verdict is what the page reports.
- **You can break it.** *Corrupt the phone's z-share (over the bound)* pushes one coefficient past `γ₁ − β`; the receiving party's norm check rejects it and **no signature is emitted**. *Corrupt it by one unit* changes the smallest coefficient by 1 — small enough that the norm check waves it through, so the Fiat–Shamir recomputation is what catches it. The verdict names which check fired, from the run.
- Its parameters carry **no security** and its signatures are **not FIPS 204** — the panel says so on screen, in the panel, before you run it.

> This repo is **educational, not production-safe**. No threshold ML-DSA scheme is NIST-standardized as of 2026.

## When to Use It

Use this demo when you want to:

- understand why threshold lattice signatures are more complicated than threshold Schnorr or BLS
- study the structure of a two-party ML-DSA protocol in a browser-only environment
- see additive secret sharing applied to ML-DSA-flavored key components
- run a genuine never-combine two-party lattice signing protocol end to end at toy parameters, and watch a corrupted z-share get rejected by the norm check or by the Fiat–Shamir check depending on how hard you push
- compare the measured wall-clock cost of the combine-then-sign path against standalone signing
- explain threshold post-quantum signing to engineers, students, auditors, or security teams
- explore future design ideas for root CAs, validator networks, recovery flows, and enterprise approvals
- Do NOT use this repository for production signing systems, HSM deployments, or compliance-sensitive infrastructure — it is a teaching demo.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-threshold-mldsa](https://systemslibrarian.github.io/crypto-lab-threshold-mldsa/)**

A guided 5-stop "Start here" path leads newcomers through the material in intuition-building order. The live UI walks through five exhibits: why threshold ML-DSA is harder than classical threshold signatures (with an interactive rejection/restart micro-demo), an **animated** round-by-round protocol walkthrough with fixed party/channel lanes where value chips travel across the channel as you advance (every step labelled real or illustrative, with an on-screen honest caveat and a jargon glossary), interactive two-party split-custody signing with separate *Signature valid* / *Distributed-trust enforced* indicators and a plain-language bridge explaining they describe one run, a comparison table of the 2024–2026 threshold ML-DSA research landscape, and real-world applications for post-quantum multi-party signing. A live additive-share combiner and an escrow-vs-ideal contrast experiment — the latter a playable animation of the never-combine ideal path — make the key-non-reconstruction gap tangible. The math is genuine ML-DSA-65 from `@noble/post-quantum`, so every emitted signature verifies under the unmodified standard FIPS 204 verifier.

## What Can Go Wrong

Threshold ML-DSA remains an active research area, and several practical issues remain:

- **No NIST threshold standard yet.** Verifier compatibility exists in research papers, but the threshold protocols themselves are not standardized.
- **Rejection sampling compounds coordination cost.** If a signing attempt is rejected, all parties must regenerate fresh randomness.
- **Communication overhead matters.** Even efficient two-party designs exchange far more than standalone signing.
- **Malicious security is difficult.** Semi-honest approximations are not enough for real-world adversaries.
- **Non-linear gadgets are tricky.** HighBits, LowBits, MakeHint, and norm checks need careful MPC treatment.
- **Implementation pitfalls remain.** Timing leaks, replay handling, message binding, transcript consistency, and abort accountability all matter.
- **This demo simplifies MPC internals.** It is meant to teach the protocol shape and compatibility goal, not to serve as a hardened implementation.

## Real-World Usage

If threshold ML-DSA matures and standardizes, likely deployment targets include:

- **post-quantum root CA protection** across multiple HSMs or organizations
- **blockchain validator signing** without single-node compromise risk
- **government and enterprise approval workflows** with t-of-n control
- **social recovery and emergency access** for long-lived user credentials
- **distributed randomness beacons** and other collective authorization systems

For now, production systems generally use classical threshold schemes such as FROST or threshold ECDSA while tracking post-quantum migration plans.

A reasonable forward-looking timeline is:

- **2026–2027:** research consolidation and cryptanalysis
- **2027–2028:** possible draft threshold standards or profiles
- **2028–2030:** early production rollouts if the field stabilizes

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-threshold-mldsa
cd crypto-lab-threshold-mldsa
npm install
npm run dev
```

## What's Real and What's Simulated

A cryptography demo earns trust by being precise about its own limits. This one draws a hard line:

**Real (standard FIPS 204):**

- Key generation, signing, and verification use `@noble/post-quantum`'s ML-DSA-65.
- The public key and every emitted signature are genuine and verify under the **unmodified** standard verifier.
- All randomness comes from the Web Crypto CSPRNG — there is no `Math.random` anywhere in `src/`.
- Additive secret sharing is real: each share on its own is uniform and reveals nothing about the secret.

**Real, but at toy parameters (`src/toy-threshold.ts`):**

- The never-combine path is an executed two-party protocol, not an animation: real nonces, real commitments, a real SHAKE256 Fiat–Shamir challenge, real per-party rejection sampling with real aborts, and a verifier that really recomputes `A·z − c·t`.
- The full secret `s = s^S + s^P` is never assembled anywhere in it.
- Its parameters (`n = 64`, `q = 8380417`, `k = l = 2`, `η = 2`, `τ = 8`, `γ₁ = 4096`) carry **no security**, and it is **not FIPS 204** — its signatures need the verifier in this repo and no standard one will accept them.

**Simulated (for teaching):**

- In the ML-DSA-65 path, the round-by-round nonce / `w₁` / challenge / `z` exchanges are *choreography*. They show the protocol's shape but do not produce the signature, and each step is explicitly labelled real or illustrative.
- That path runs no MPC, so it reports no "bytes exchanged" figure — inventing one would be a fabricated measurement.
- **To emit a standard FIPS 204 signature, the demo combines the two additive byte shares into the full secret key in one place** and calls the standard signer. That path therefore does **not** achieve real key-non-reconstruction.

Bottom line: the ML-DSA-65 path has real parameters and a standard-verifiable signature but only illustrates distributed trust; the toy path genuinely enforces distributed trust but at dimensions too small to secure anything. Having both at once is the open research problem this lab exists to explain, and the lab shows you each half rather than blurring them together.

## Stack

Browser-based educational demo of ML-DSA (NIST FIPS 204, the standardized post-quantum digital signature algorithm) held in two-party split custody. The app illustrates the *shape* of a Trilithium-style two-party signing flow, but the emitted signature is produced by combining the two additive byte shares of the genuine secret key in one place and calling the standard signer — so it still verifies with the unmodified ML-DSA verifier while being honest that it does not enforce key-non-reconstruction.

Stack: Vite + TypeScript strict + vanilla CSS + `@noble/post-quantum/ml-dsa`. No backends.

## Verification

```bash
npm run build    # typecheck (tsc) + production build
npm test         # vitest crypto unit tests (KATs / round-trip / forgery-rejection)
npm run verify   # end-to-end verification suite (exits non-zero on failure)
```

`npm test` runs focused crypto unit tests: additive byte/polynomial sharing round-trips,
that the recombined shares are bound to **this** public key (and that a foreign public key
is rejected — the regression that guards the old share/key disconnect), that a single party
cannot forge, forgery/tamper rejection by the standard verifier, and that no fabricated MPC
byte counts leak into results. `npm run verify` additionally checks the no-`Math.random`
rule and the honesty disclosures. `build`, `test`, and `verify` all run on every push and
pull request via GitHub Actions (`.github/workflows/deploy.yml`).

## Repo Description

> Browser-based educational demo of ML-DSA-65 (FIPS 204) in two-party split custody — the genuine secret key is additively shared between server and phone so neither party can sign alone, and combining both shares produces a signature that verifies with the standard verifier. It teaches the *shape* of Trilithium-style (2025) threshold lattice signing and explains why it is harder than classical threshold signatures. It does **not** achieve key-non-reconstruction: to sign, the two shares are combined in one place — closing that gap is the open research problem. Research status: no NIST threshold standard yet, expected 2027+.

## Suggested GitHub Topics

```text
cryptography
post-quantum
ml-dsa
threshold-signatures
distributed-signing
multi-party-computation
trilithium
lattice-cryptography
fips-204
mpc
browser-demo
educational
typescript
vite
```

## Research boundary (checked 22 October 2026)

The demo’s FIPS 204 path reconstructs the full key; the never-combine path uses non-FIPS toy parameters. These are limits of this implementation. [Celi et al., Efficient Threshold ML-DSA](https://www.usenix.org/conference/usenixsecurity26/presentation/celi), USENIX Security, August 2026, implements standard-verifier-compatible distributed signing in Go for up to six parties. The [Mithril author presentation](https://csrc.nist.gov/presentations/2026/mpts2026-3b7), 28 January 2026, states dishonest-majority security, DKG, and sharing an existing key while preserving its public key. This research is not a NIST threshold standard or a validation of this demo. [NIST IR 8214C](https://csrc.nist.gov/pubs/ir/8214/c/final), final 20 January 2026, calls for submissions.

**Fault replay is a separate threat model.** [Meng, ePrint 2026/2566](https://eprint.iacr.org/2026/2566) (preprint; received 20 October, published 21 October 2026) reports Mithril implementation experiments under forced cross-session sample replay, such as RNG state rollback, with coordinator-visible per-party responses. These conditions enable share recovery even while individual signatures verify; faulting enough participants can expose the threshold key. Malicious-participant security does not automatically cover this fault model. The paper's other scheme analyses have different evidence levels; this is not a blanket break of threshold signatures. Neither the reconstructed-key FIPS path nor the never-combine toy path implements Mithril or reproduces this attack. Exhibit 4 links the source beside the research comparison.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **ML-DSA standard.** National Institute of Standards and Technology (US). Module-Lattice-Based Digital Signature Standard. FIPS 204, 2024. [doi:10.6028/NIST.FIPS.204](https://doi.org/10.6028/NIST.FIPS.204). Defining standard for the verifier-compatible signature format discussed by the lab.
- **Original CRYSTALS-Dilithium paper.** Léo Ducas, Eike Kiltz, Tancrède Lepoint, Vadim Lyubashevsky, Peter Schwabe, Gregor Seiler, Damien Stehlé. CRYSTALS-Dilithium: A Lattice-Based Digital Signature Scheme. IACR Transactions on Cryptographic Hardware and Embedded Systems, 2018(1), pp. 238–268, 2018. [doi:10.46586/tches.v2018.i1.238-268](https://doi.org/10.46586/tches.v2018.i1.238-268). The scheme that FIPS 204 standardizes as ML-DSA, as its designers first published it: a lattice signature built without Gaussian sampling so that it can run in constant time, and the single-signer algorithm this lab splits between a server and a phone.
- **Distributed Fiat–Shamir-with-aborts signing.** Ivan Damgård, Claudio Orlandi, Akira Takahashi, Mehdi Tibouchi. Two-Round n-out-of-n and Multi-Signatures and Trapdoor Commitment from Lattices. Journal of Cryptology 35(2), article 14, 2022. [doi:10.1007/s00145-022-09425-3](https://doi.org/10.1007/s00145-022-09425-3). Lattice n-out-of-n signing in the Fiat–Shamir-with-aborts style of the never-combine path, with a proof from module SIS and LWE; it explains that a party which aborts after sending its first message can leak, and hides that message in a homomorphic commitment, a step the toy path here leaves out.
- **Trilithium published construction.** Semjon-Sona Kravtšenko, Peeter Laud, Nikita Snetkov. Trilithium: Efficient and Universally Composable Distributed ML-DSA Signing. Computer Security – ESORICS 2026, pp. 502–521 (online 2026; proceedings citation 2027). [doi:10.1007/978-3-032-38695-3_25](https://doi.org/10.1007/978-3-032-38695-3_25). Published chapter; its three-author byline is distinct from the earlier four-author preprint. The lab’s split-custody demonstration remains separately scoped.
- **Side-channel key recovery from rejected signatures.** Yuanyuan Zhou, Weijia Wang, Yiteng Sun, Yu Yu. Rejected Signatures’ Challenges Pose New Challenges: Key Recovery of CRYSTALS-Dilithium via Side-Channel Attacks. IACR Transactions on Cryptographic Hardware and Embedded Systems, 2025(4), pp. 817–847, 2025. [doi:10.46586/tches.v2025.i4.817-847](https://doi.org/10.46586/tches.v2025.i4.817-847). Recovers the Dilithium private key from the challenges and responses of rejected attempts, read from single power traces of a Cortex-M4; a practical case of why the lab's glossary says the parties must decide accept or reject without revealing a rejected z.
- **Fault-induced nonce reuse.** Leon Groot Bruinderink, Peter Pessl. Differential Fault Attacks on Deterministic Lattice Signatures. IACR Transactions on Cryptographic Hardware and Embedded Systems, 2018(3), pp. 21–43, 2018. [doi:10.46586/tches.v2018.i3.21-43](https://doi.org/10.46586/tches.v2018.i3.21-43). Shows that a single random fault can make deterministic Dilithium reuse a nonce and give up a secret-key element, and that a partial nonce reuse does so while the faulted signatures still verify; the single-signer form of the nonce rule in the glossary and of the fault-replay research in Exhibit 4.
- **SHA-3 and SHAKE functions.** National Institute of Standards and Technology (US). SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions. FIPS 202, 2015. [doi:10.6028/NIST.FIPS.202](https://doi.org/10.6028/NIST.FIPS.202). Defining standard for the hash and extendable-output primitives in ML-DSA.
- **The original FROST construction.** Chelsea Komlo, Ian Goldberg. FROST: Flexible Round-Optimized Schnorr Threshold Signatures. Selected Areas in Cryptography — SAC 2020, LNCS 12804, pp. 34–65, 2021. [doi:10.1007/978-3-030-81652-0_2](https://doi.org/10.1007/978-3-030-81652-0_2). The original FROST construction provides the classical threshold-Schnorr comparison named in the lab’s learning path. Compare its distributed-signing design with the distinct ML-DSA research; it is not a lattice signature or a proof of this lab’s toy composition.
- **Map of threshold ML-DSA designs.** Claude (Anthropic), “Threshold ML-DSA,” crypto-notes, note 000001, December 2026. Preprint, AI-written, not peer reviewed. [Official source (no DOI)](https://github.com/anthropics/crypto-notes/tree/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000001-threshold-ml-dsa). Surveys published schemes and 35 of its own designs for threshold signatures that an unmodified FIPS 204 verifier accepts at ML-DSA-65, sorted by how each handles the rejection test and generates the nonce. Useful for seeing why rejection sampling makes the threshold setting hard. None of its designs is implemented in this lab.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Dilithium Seal](https://systemslibrarian.github.io/crypto-lab-dilithium-seal/)
- [Dilithium Reject](https://systemslibrarian.github.io/crypto-lab-dilithium-reject/)
- [FROST Threshold](https://systemslibrarian.github.io/crypto-lab-frost-threshold/)
- [Threshold Decrypt](https://systemslibrarian.github.io/crypto-lab-threshold-decrypt/)
- [VSS Gate](https://systemslibrarian.github.io/crypto-lab-vss-gate/)
- [Hybrid Sign](https://systemslibrarian.github.io/crypto-lab-hybrid-sign/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
