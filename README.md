# Dedup Vault

## What It Is

Dedup Vault is an executable lesson about encrypted deduplication, message-locked encryption (MLE), and server-aided key derivation. Two synthetic users upload the same bytes in three modes, and the page computes which encrypted objects become equal, what storage is saved, and when a dictionary attacker can confirm a guess. Its Challenge lets a learner write Python that finds which file of a short public list the vault stored, first with local keys (every guess can be tested) and then with a key server that answers only three times, and its visible Further reading section ties each exercise to the primary literature. The implementation uses real AES-128-CTR, AES-SIV-CMAC-256, SHA-256, and RFC 9497 P256-SHA256 VOPRF operations in the browser. Its storage, authentication, quota, and role boundaries are explicit teaching models, not hardened operational controls; this is not production storage software.

The page derives every displayed result from the TypeScript implementation in `src/`; it does not substitute hardcoded attack outcomes or storage totals.

### Fresh per-upload encryption

Each upload draws a new 128-bit data key and encrypts its file with AES-128-CTR. The counter is the all-zero 128-bit value, and each independently random key is used for one message. Equal plaintext uploads therefore normally have unequal data ciphertexts and occupy two content objects.

This is the no-deduplication comparison. It is not authenticated data encryption, and the demo does not recommend this construction as a production envelope format.

### Local message-locked encryption

The local mode follows the concrete convergent-encryption formula described in DupLESS, with one setup adaptation:

```text
data_key = first128(SHA-256(P || file))
Cdata    = AES-128-CTR(data_key, counter = 0, file)
```

DupLESS samples `P` as a random 128-bit public setup parameter. This lab instead fixes `P` to a reproducible, lesson-specific 16-byte application value in `src/crypto/aes.ts`. It separates this lesson's key space; it is not a password, salt, or defense against a dictionary attack. Equal files produce equal keys and equal `Cdata`, so a storage observer learns equality and an attacker can test low-entropy candidates offline.

### Server-aided derivation

The server-aided mode first computes a length-framed SHA-256 input over the scheme label, `P`, and the entire file. It then runs RFC 9497 VOPRF mode with the P256-SHA256 suite:

```text
input    = SHA-256(frame("dedup-vault/v1/voprf-input", P, file))
output   = VOPRF.Finalize(input, blind, evaluated, blinded, public_key, proof)
data_key = first128(output)
Cdata    = AES-128-CTR(data_key, counter = 0, file)
```

The client pins a public key before its request sequence and verifies the DLEQ proof against that key during `Finalize`; a changed proof, evaluated element, or coherent response under a substitute key is rejected. The proof establishes consistency with the pinned key, not that the key is authentic. Authentic public-key provisioning is outside the model. The modeled key server accepts only an allowlisted principal label before evaluation and allows exactly `q` successful requests per principal and epoch. That label represents the result of an external authentication step; this lab does not implement an authentication protocol.

This is a modern P-256 VOPRF adaptation of the server-aided idea in DupLESS. DupLESS used a blind-RSA OPRF, so its original proof does not automatically establish this substituted construction. The model demonstrates the boundary: rate limiting can delay a dictionary search, but additional identities, later epochs, collusion, or key-server compromise expand or remove that online boundary.

### Per-user key capsules

Each user has a distinct wrapping key, and each reference has a distinct capsule. The 16-byte data key is wrapped with RFC 5297 AES-SIV-CMAC-256 under a 32-byte combined key containing two AES-128 subkeys. This is another explicit adaptation: DupLESS section 6 uses an HMAC-SHA256/AES-CTR SIV construction, produces a 384-bit `Ckey`, and includes path/name handling that this lesson omits. Four associated-data components here bind the capsule to:

1. the capsule scheme and version;
2. the owner identity;
3. the reference identifier; and
4. the complete data ciphertext.

Changing any bound value, the capsule, or the wrapping key makes opening fail. Owner and reference strings must be well-formed Unicode so UTF-8 encoding cannot merge distinct JavaScript strings through replacement-character substitution. The storage layer deduplicates `Cdata` only after complete byte equality; its SHA-256 index only selects a candidate bucket. A test injects an index collision and proves unequal ciphertexts remain separate.

The displayed “stored bytes” deliberately counts unique data-ciphertext bytes plus capsule bytes. It excludes object indexes, owner/reference strings, maps, allocator overhead, and protocol traffic. Both logical data bytes and the narrower physical-data ratio remain visible so capsule overhead is not silently presented as saved data.

## Exhibits

1. **Equal file, three encryption choices** compares actual keys, ciphertext equality, object counts, capsules, bytes, and the data-deduplication ratio.
2. **Dictionary pressure and the online boundary** computes a local offline hit and miss, server-aided guesses inside and beyond `q`, a principal absent from the allowlist, separate principal budgets, a later rate epoch, key-server compromise, and proof tampering.
3. **Who learns what?** separates client, key-server, storage-server, storage-only-attacker, allowlisted guessing-client, and combined key-server-plus-ciphertext-compromise views.
4. **Boundaries: possession, authorization, deletion, revocation, rotation** executes possession, authorization, replay, reference-count deletion, prospective revocation, and key rotation.
5. **Construction, adaptation, and limits** keeps the adaptation, primitive choices, primary sources, and nonclaims visible.
6. **Challenge** runs learner-written Python against a fresh, uniformly chosen stored file from an eight-file public dictionary, first with all eight local checks and then with three server-aided checks (see below).

The uncollapsed **Further reading** section follows the exhibits and Challenge. Its per-exhibit notes, citations, catalog identifiers, and DOI or official-source links live in `src/reading.json`, which the Challenge cards read too; run `npm run reading:write` after editing it, and `npm run build` checks that the page and this README match. Additional governing standards retained by the existing exhibits are [RFC 5297: Synthetic Initialization Vector (SIV) Authenticated Encryption](https://www.rfc-editor.org/rfc/rfc5297) and [NIST SP 800-38A: Block Cipher Modes of Operation](https://csrc.nist.gov/pubs/sp/800/38/a/final).

The possession exercise uses a fresh nonce and a short hash response over that nonce and the complete modeled ciphertext. It saves retransmitting the object, but both sides read the whole object. It shows why a blob identifier alone is not possession and why possession is not authorization; it is not the formal, leakage-resilient, scalable proof-of-ownership construction of Halevi, Harnik, Pinkas, and Shulman-Peleg.

## When to Use It

- Use it to compare randomized and deterministic encrypted storage, because the same input is executed through all three modes with measured equality and byte accounting.
- Use it to study offline versus rate-limited dictionary attacks, because candidate ciphertexts and VOPRF queries are computed rather than narrated.
- Use it for reviewing deduplication boundaries, because possession, authorization, deletion, revocation, rotation, and compromise are separate executable cases.
- Do not use it to protect real files or operate a key service, because it is a demo app and does not provide hardened operational controls.

## Live Demo

Open [Dedup Vault on GitHub Pages](https://systemslibrarian.github.io/crypto-lab-dedup-vault/). Change the synthetic file, run all experiments, compare physical storage across modes, inspect each role's view, and follow the computed attack and lifecycle outcomes.

## What Can Go Wrong

- All roles execute in one browser origin. The UI does not establish process, network, hardware, or secret isolation.
- In this model, deterministic data ciphertext exposes repeat equality and the unpadded ciphertext exposes length. The storage service observes upload timing, references and deletion activity in both deterministic and random-key modes.
- Low-entropy files remain guessable. A per-principal request budget delays guesses; it does not create entropy or solve Sybil, distributed, eventual, or compromise attacks.
- The deterministic modes deliberately repeat an AES-CTR key and counter when the exact same plaintext value is repeated, exposing the equality needed for deduplication and departing from ordinary CTR counter uniqueness. The model intends each derived key for only one distinct plaintext value; using that key/counter pair for any different plaintext exposes the plaintext XOR.
- The data ciphertext has no independent authentication tag. The authenticated per-user capsule commits to the complete ciphertext, so an authorized client detects changes when opening the capsule; this is not a general multi-writer storage design.
- The capsule detects unauthenticated byte changes, but without trusted external version state it does not detect rollback or replay of an older valid `(Cdata, capsule)` pair.
- Revocation blocks future modeled storage reads and VOPRF derivations. It cannot erase plaintext, ciphertext, or keys already cached by a formerly authorized client.
- Rotation changes future VOPRF output and ciphertext. It neither rewrites nor revokes old objects.
- JavaScript execution is not guaranteed constant-time.
- [Noble Curves' security record](https://github.com/paulmillr/noble-curves/blob/main/README.md#security) identifies an all-scope Trail of Bits review of version 2.3.0; this lesson pins the later [2.4.0 release](https://github.com/paulmillr/noble-curves/releases/tag/2.4.0). [Noble Ciphers' security record](https://github.com/paulmillr/noble-ciphers/blob/main/README.md#security) identifies an all-scope Cure53 review of version 1.0.0, while [AES-SIV was introduced in version 2.1.1](https://github.com/paulmillr/noble-ciphers/releases/tag/2.1.1). Upstream vector and self-audit evidence is useful, but this exact AES-SIV code is not covered by that independent audit.

See [SECURITY.md](SECURITY.md) and [docs/a-d-01-brief.md](docs/a-d-01-brief.md) for the threat model and acceptance mapping.

## Real-World Usage

Encrypted backup and object-storage designs may seek deduplication so repeated content consumes one physical object. Message-locked encryption makes that possible by deriving stable encryption material from the message, but the equality signal and low-entropy dictionary risk are part of the construction, not incidental implementation bugs. DupLESS introduced a server-aided approach that makes each guess interact with a rate-limited key server; this lab preserves that teaching boundary while clearly labeling its modern P-256 VOPRF and RFC 5297 capsule substitutions.

## Challenge: find the stored file

The program `def recover(oracle) -> bytes:` plays one game at a time. In each game the vault stores one of eight public 32-byte files, chosen with `crypto.getRandomValues`, each with the same chance. `oracle.info(None)` (once) returns the mode, the eight files, the budget and the calls remaining. `oracle.test(candidate)` takes one file from that list, encrypts it with the lab's own functions (`deriveLocalDataKey` or `deriveServerDataKey`, then `encryptData`) and says `match` or `no-match` by comparing with the stored ciphertext. The program wins when it returns the exact stored file; it returns `b""` when it did not find it.

| Exercise                           | Test calls                                                    | Worked loop  | One blind guess |
| ---------------------------------- | ------------------------------------------------------------- | ------------ | --------------- |
| Local MLE: offline dictionary      | 8                                                             | 8 of 8 games | 1 in 8          |
| Server-aided: three online guesses | 3 answered; the 4th returns `rate-limited`, a 5th is an error | 3 in 8       | 1 in 8          |

In server-aided mode a new VOPRF key is made for every game. Testing three files and then making one blind guess among the other five wins 4 games in 8 (3/8 + 5/8 × 1/5); no program can do better with three answers. A file outside the dictionary, a value that is not bytes, a second `info` call, an extra call, an error or more than 4 seconds ends the game as an error, never as a win.

## Python Kit

Download `dedup-vault-python-kit.zip` from the Challenge panel, unzip it, and run `python3 run_game.py starters/recover.py` (add `--mode server-aided` for the second exercise, `--trials 200` for more games). The kit's `oracle.py` keeps the same eight files, budgets, checks, order of checks and texts (`fixtures/messages.json`, read by the page too); it compares files instead of ciphertexts, which gives the same answers because equal files give equal ciphertexts. `run_game.py` runs the program in a separate Python process that gets only `info` and `test`, with 4 seconds per game. `python3 -m unittest discover -s tests` runs the kit's 18 tests; `npm test` runs them too when Python 3.10 or newer is installed.

## How to Run Locally

Use Node.js 22.13 or newer within the 22.x line, Node.js 24.x, or Node.js 26 or newer. That range is the intersection supported by the locked development toolchain; the runtime Noble dependencies themselves require Node 20.19 or newer.

```sh
npm ci
npm run dev
```

The application is a static browser lesson with no backend, accounts, or persistent secrets.

## Build & Verify

The unit suite contains 58 tests, one of which runs the 18 standard-library Python-kit tests. It anchors RFC 9497 Appendix A.3.2.1 P256-SHA256 VOPRF key derivation/proof/output, RFC 5297 Appendix A.1 deterministic and Appendix A.2 nonce-based AES-SIV, and NIST SP 800-38A Appendix F.5 AES-128-CTR. Negative tests cover proof, evaluated-element, public-key, associated-data, ciphertext, capsule, and key tampering; quota and allowlist boundaries; retrieval and collision handling; deletion, replay, authorization, revocation, rotation, and dictionary cases. Challenge tests prove exact eight-of-eight local recovery, exact three-of-eight fixed-order server recovery, the one-of-eight blind baseline, a fresh uniform target, what `info` discloses, every refusal and its text, strict returned-value parsing, budget enforcement, and independent fixture reproduction, and that the text shown before a run does not give the predicted rates away.

The browser suite contains 31 learner-claim, Challenge, Further reading, and accessibility/reflow tests. Claim tests independently recalculate visible byte counts and decrypt displayed AES-CTR ciphertext with WebCrypto. Challenge tests exercise the real self-hosted Python runtime, both oracle modes, lifecycle and duplicate-run rules, sharing, timeout recovery, load failure, misuse of the oracle (a file outside the dictionary, text instead of bytes, a second `info` call, a fifth server call, a wrong answer length) with the same words as the kit, and fail-closed schema errors; `npm run test:claims` runs them. Accessibility tests cover axe violations and incomplete results, arithmetic text and non-text contrast, generated content, keyboard navigation, the exhibit strip, fleet chrome, the dark-only theme under both operating-system color preferences, reduced motion, and 320/380/390/768/1440-pixel reflow. The existing mutation runner starts from a clean committed baseline and requires all 24 concrete source mutations to move the built bundle and fail their named owning test; the Challenge runner (`npm run test:challenge-mutation`) makes 16 deliberate mistakes in the game, one for each win condition, limit, refusal, random draw and disclosed value, and requires each to fail its named test.

```sh
npm run format:check
npm run typecheck
npm run lint
npm run test:coverage
npm run build
npm audit --audit-level=high
npx playwright install chromium
npm run test:claims
npm run test:a11y
npm run test:mutations
```

`npm run ci` runs the static, unit, coverage, and build portion. GitHub Actions runs the complete gate before publishing GitHub Pages. The deployed lesson includes the runtime dependency copyright and MIT license text at [THIRD_PARTY_NOTICES.txt](https://systemslibrarian.github.io/crypto-lab-dedup-vault/THIRD_PARTY_NOTICES.txt).

The lab is MIT licensed; see [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Equal-file comparison.** John R. Douceur, Atul Adya, William J. Bolosky, Dan Simon and Marvin Theimer, “Reclaiming space from duplicate files in a serverless distributed file system,” Proceedings of the 22nd International Conference on Distributed Computing Systems (ICDCS 2002), 2002, pp. 617–624. [doi:10.1109/ICDCS.2002.1022312](https://doi.org/10.1109/ICDCS.2002.1022312). Equal-file comparison: Presents convergent encryption, which lets duplicate files be coalesced into the space of a single file even when different users encrypt them with their own keys; this lab’s local MLE mode follows that convergent-encryption formula.
- **Equal-file comparison, Challenge: local MLE.** Mihir Bellare, Sriram Keelveedhi and Thomas Ristenpart, “Message-Locked Encryption and Secure Deduplication,” IACR Cryptology ePrint Archive, Report 2012/631, 2012. Full version of the paper in Advances in Cryptology – EUROCRYPT 2013, Lecture Notes in Computer Science 7881, doi:10.1007/978-3-642-38348-9_18. [Official source (no DOI)](https://eprint.iacr.org/2012/631). Equal-file comparison: Definitions one through four and the security discussion separate message equality from the broader side information a deduplicating service exposes. Challenge: local MLE: Defines message-locked encryption, where the key is computed from the message itself. So anyone can check each file of a short public list offline.
- **Dictionary pressure, Challenge: server-aided.** Mihir Bellare, Sriram Keelveedhi and Thomas Ristenpart, “DupLESS: Server-Aided Encryption for Deduplicated Storage,” IACR Cryptology ePrint Archive, Report 2013/429, 2013. [Official source (no DOI)](https://eprint.iacr.org/2013/429). Dictionary pressure: Sections three through five introduce the server-aided dictionary boundary and its rate-limiting assumptions. Challenge: server-aided: Gets each file key from a key server through an oblivious PRF, so every guess needs the server's help.
- **Construction and limits.** Phillip Rogaway and Thomas Shrimpton, “A Provable-Security Treatment of the Key-Wrap Problem,” Advances in Cryptology – EUROCRYPT 2006, Lecture Notes in Computer Science 4004, 2006, pp. 373–390. [doi:10.1007/11761679_23](https://doi.org/10.1007/11761679_23). Construction and limits: Gives a provable-security treatment of the key-wrap problem, the job this lab’s per-user AES-SIV capsules do when they wrap each owner’s data key.
- **Equal-file comparison.** Danny Harnik, Benny Pinkas and Alexandra Shulman-Peleg, “Side Channels in Cloud Services: Deduplication in Cloud Storage,” IEEE Security & Privacy, vol. 8, no. 6, 2010, pp. 40–47. [doi:10.1109/MSP.2010.187](https://doi.org/10.1109/MSP.2010.187). Equal-file comparison: Shows that cross-user deduplication in cloud storage is a side channel with serious privacy implications and describes simple mechanisms that greatly reduce the risk of data leakage, the leakage that Exhibits 1 to 3 and the Challenge measure for encrypted deduplication.
- **Possession and lifecycle boundaries.** Shai Halevi, Danny Harnik, Benny Pinkas and Alexandra Shulman-Peleg, “Proofs of ownership in remote storage systems,” Proceedings of the 18th ACM Conference on Computer and Communications Security, 2011, pp. 491–500. [doi:10.1145/2046707.2046765](https://doi.org/10.1145/2046707.2046765). Possession and lifecycle boundaries: Sections three through five distinguish a proof-of-ownership protocol from a short identifier or an authorization grant.
- **Dictionary pressure, Challenge: server-aided.** A. Davidson, A. Faz-Hernandez, N. Sullivan and C. A. Wood, “Oblivious Pseudorandom Functions (OPRFs) Using Prime-Order Groups,” RFC 9497, 2023. [doi:10.17487/RFC9497](https://doi.org/10.17487/RFC9497). Dictionary pressure: Sections two, three and four define the VOPRF messages and proof verification used by this lab’s modern adaptation. Challenge: server-aided: Defines the VOPRF that the key server runs in this game. The game limits how many VOPRF answers you get.
- **Construction and limits.** Yitao Duan, “Distributed Key Generation for Encrypted Deduplication: Achieving the Strongest Privacy,” Proceedings of the 6th edition of the ACM Workshop on Cloud Computing Security, 2014, pp. 57–68. [doi:10.1145/2664168.2664169](https://doi.org/10.1145/2664168.2664169). Construction and limits: Sections three through five move trust across multiple key servers while retaining a stated threshold and compromise model.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Envelope KMS](https://systemslibrarian.github.io/crypto-lab-envelope-kms/)
- [OPAQUE Gate](https://systemslibrarian.github.io/crypto-lab-opaque-gate/)
- [ORAM Vault](https://systemslibrarian.github.io/crypto-lab-oram-vault/)

<!-- END GENERATED RELATED DEMOS -->

How the related labs connect to this one:

- [Envelope KMS](https://systemslibrarian.github.io/crypto-lab-envelope-kms/) compares randomized envelope encryption, wrapping, rewrapping, and compromise scope.
- [OPAQUE Gate](https://systemslibrarian.github.io/crypto-lab-opaque-gate/) gives an OPRF a different role inside a password-authentication protocol.
- [ORAM Vault](https://systemslibrarian.github.io/crypto-lab-oram-vault/) examines access-pattern leakage that ciphertext confidentiality alone does not hide.

---

_One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite._

_"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31_
