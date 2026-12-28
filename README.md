# crypto-lab-web-of-trust

## What It Is

An interactive model of the PGP/OpenPGP **Web of Trust** using real signatures via the Web Crypto API. Identities sign each other's keys (certifications) with Ed25519 — and the engine automatically falls back to ECDSA P-256 on runtimes that lack Ed25519 — and then the GnuPG-style trust computation decides which keys are VALID from your point of view, based on owner-trust (full / marginal / none), a marginals-needed quorum, and a maximum trust depth. Only certifications whose signatures actually verify cryptographically are counted, and each signed payload binds the subject's name to the full SHA-256 JWK thumbprint defined by [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html) (using the Ed25519 OKP members defined by [RFC 8037 §2](https://www.rfc-editor.org/rfc/rfc8037.html#section-2)). The point is to make a decentralized trust model concrete: deciding which public keys are real **without** a central authority, by walking a graph of signatures through people you have chosen to trust. Every primitive — keypair generation, signing, signature verification, and the trust walk — is real TypeScript running in the browser. What is deliberately **not** modelled is the OpenPGP packet / armor format: certifications here are plain JSON, not RFC 4880 binary packets. This is a faithful model of the trust logic, not a re-implementation of GnuPG's wire format.

## When to Use It

- **Understanding GPG / PGP trust** — make owner-trust, key validity, marginals-needed, and trust depth concrete by watching them change live.
- **Contrasting decentralized vs hierarchical trust** — read alongside the sibling [`crypto-lab-pki-chain`](https://systemslibrarian.github.io/crypto-lab-pki-chain/) demo, which walks the CA / PKI model in the opposite direction.
- **Teaching owner-trust vs validity** — these are different things, and the distinction is the most common GnuPG stumbling block.
- **Reasoning about key-signing parties** — see why the bootstrap matters and what a single over-trusted introducer does to your trust frontier.
- **Do NOT use this for production key management** — Web of Trust does not scale to trusting strangers at web scale; that is exactly why TLS uses hierarchical PKI instead. This toy model is for learning, not for managing real keys. For real OpenPGP use GnuPG (`gpg`), Sequoia-PGP, or a vetted library.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-web-of-trust](https://systemslibrarian.github.io/crypto-lab-web-of-trust/)**

The page walks through seven sections and a Python Challenge, and the sample network builds itself on page load. **The keyring** generates a small social graph of real keypairs in your browser (You, Alice, Bob, Carol, Dave, Eve, Frank, Heretic, Stranger) and the certifications between them; you can add your own certifications, inspect the exact signed bytes behind any of them, and revoke keys or individual certifications. **Your trust settings** let you assign owner-trust (full / marginal / none) to each non-you identity and adjust the policy — `marginalsNeeded` (default 3) and `maxDepth` (default 5) — matching GnuPG's defaults. **Compute web of trust** shows every key with a valid / invalid badge, the depth it was validated at, and the reason — and clicking any node in the trust graph (or any key name in the table) traces the exact chain of introducers behind that verdict, or names the rule that stopped each dead certification from counting. **Break trust** runs five scenarios with a guided tour: a forged certification (the bogus signature fails to verify and the target stays invalid — the crypto enforces this, not policy), an orphan key nobody trusted has signed, an over-trusted introducer that suddenly validates a downstream key, a depth cutoff that drops distant keys, and an SKS-style flood of 50 real-but-untrusted signatures that changes nothing cryptographically. The remaining sections compare Web of Trust to hierarchical PKI and explain where the model is actually deployed today (GnuPG, key-signing parties, Linux distribution signing, the SKS keyserver flooding incident, sigstore-style attestations).

## Challenge: Which Keys Are Valid?

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-web-of-trust/#challenge) lets students write and run Python in the page. It has one exercise, at intermediate level.

| The program receives | It must return |
| --- | --- |
| your owner trust in eight people, the number of marginal signatures that a key needs, the depth limit, and about 20 signatures with the name that each one claims and the key that really made it | a list of eight answers: `True` if the key of that person is valid for you, and `False` if not |

A game is won only when all answers agree with the lab. The lab computes no outcome before it has the answers. It then makes nine real key pairs and real signatures in a separate keyring, and asks `computeValidity`, the same trust engine that fills the table in **Compute web of trust**.

| Program | Predicted wins | Why |
| --- | --- | --- |
| The worked solution | every game | It leaves out the forged signatures and goes outward from your own key, one depth at a time. |
| The starter, which answers `False` for everything | none | In every game at least three keys are valid. |
| A program that does not ask whether the signer's own key is valid | none | In every game it accepts a key that only unknown or invalid keys support. |
| The best guess without the facts | 1 in 182 | The answers are drawn first, and the 182 possible lists are equally likely. |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. The result is about the trust rule of this lab. It does not show that a valid key belongs to an honest person.

The rules of the game are in `src/challenge/which-keys-are-valid.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `web-of-trust-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else. Python's standard library has no signatures, so the kit has a small Schnorr signature of its own. Its source is in [`python/`](python/), with its own [README](python/README.md).

## What Can Go Wrong

- A single over-trusted introducer becomes a chokepoint: marking the wrong identity "fully trusted" can validate every key it has signed, including malicious ones.
- The bootstrap problem: a brand-new key nobody has certified has no path to validity, which is why key-signing parties and trusted introducers matter.
- Web of Trust does not scale to trusting strangers — the model breaks down at web scale, which is precisely why TLS adopted hierarchical PKI instead.
- Forged certifications are caught only because signatures are verified cryptographically; trust policy alone never makes a bad signature valid.
- Keyserver and distribution risks are real: the SKS keyserver certificate-flooding incident showed how unauthenticated certification attachment can be abused; revocation and key hygiene remain hard in practice.
- Comparing a truncated key identifier is not comparing a key: RFC 4880 §12.2 defines a V4 fingerprint as the full 160-bit (20-byte) SHA-1 of the public-key packet and the Key ID as merely its low-order 64 bits, while noting that Key IDs can collide. The Evil 32 project demonstrated this at scale in 2014, finding a colliding 32-bit key ID for every key in the Web of Trust strong set. The identifiers this demo displays are deliberately truncated to 8 bytes and labelled as such in the UI, so the shortcut is visible rather than implied; the signature payloads never use those display IDs and bind the full 32-byte JWK thumbprint instead.

## Real-World Usage

- GnuPG (`gpg`) and Sequoia-PGP implement the OpenPGP Web of Trust for email and file signing/encryption.
- Key-signing parties and trusted-introducer setups bootstrap validity within communities and organizations.
- Linux distributions sign packages and releases with PGP keys, with trust rooted in maintainer keys.
- The SKS keyserver network historically distributed OpenPGP certifications (and exposed the flooding-attack weakness).
- Modern attestation systems such as sigstore echo the same web-of-attestation idea in a different form.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-web-of-trust
cd crypto-lab-web-of-trust
npm install
npm run dev
npm test             # the Python kit's tests, then the unit tests
```

The Challenge adds:

- 11 unit tests: scenarios worked out by hand and run with the lab's own code, the win and lose check, fresh scenarios, and every refused answer.
- 15 tests of the Python kit, which run with `npm test` and need only Python 3.10 or newer.
- 13 browser tests that run real Python in the page, with an axe check of the finished panel at three widths.
- `npm run test:challenge-mutations`, which makes 5 deliberate mistakes in the rules, one at a time, and requires a named test to fail for each. The record is `mutation-evidence-challenge.json`.

## Independent public observers

The “Same signatures. Different received records” section snapshots two public keyrings, issues a genuine signed revocation and delivers it separately. A corrupted signature is rejected before storage; key revocations must be self-signed in this model. Owner trust stays local. The experiment shows received records, last accepted event and computed reasons. It neither contacts a keyserver nor implements OpenPGP packets, reason codes or designated revokers. Revocation does not erase existing copies.

Unit coverage checks delayed delivery, copy isolation, forged signatures, wrong-owner signatures and independent owner trust. The browser regression exercises the corresponding visible states. Sources are credited in the rendered section by title and printed page.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **OpenPGP format reference.** P. Wouters (ed.), D. Huigens, J. Winter, Y. Niibe. OpenPGP. RFC 9580, 2024. [doi:10.17487/RFC9580](https://doi.org/10.17487/RFC9580). The OpenPGP format specification for comparison with the lab’s abstract trust graph.
- **Study of the OpenPGP Web of Trust.** A. Ulrich, R. Holz, P. Hauck, G. Carle. Investigating the OpenPGP Web of Trust. Computer Security – ESORICS 2011, Springer, 2011. [doi:10.1007/978-3-642-23822-2_27](https://doi.org/10.1007/978-3-642-23822-2_27). Investigates the OpenPGP Web of Trust itself, the deployed network that this lab’s small keyring models.
- **Compromised keys in the Web of Trust.** A. Barenghi, A. Di Federico, G. Pelosi, S. Sanfilippo. Challenging the Trustworthiness of PGP: Is the Web-of-Trust Tear-Proof? Computer Security – ESORICS 2015, Springer, 2015. [doi:10.1007/978-3-319-24174-6_22](https://doi.org/10.1007/978-3-319-24174-6_22). Analyses a threat model built on compromising OpenPGP keypairs and estimates that, although few weak keypairs turn up in the global key repository, about 70% of the Web-of-Trust strong set is potentially affected under its assumptions; the lab’s forged Alice → Stranger certification fails only because the forger lacks Alice’s private key.
- **Curated Web of Trust in Debian.** G. Wolf, V. González Quiroga. Insights on the large-scale deployment of a curated Web-of-Trust: the Debian project’s cryptographic keyring. Journal of Internet Services and Applications 9(1):11, Springer, 2018. [doi:10.1186/s13174-018-0082-7](https://doi.org/10.1186/s13174-018-0082-7). Explains why the Debian project authenticates its participants with a curated Web of Trust, since centralized PKI did not fit its flat organization and the plain OpenPGP Web of Trust was insufficient by itself: a real-world answer to this lab’s Web of Trust versus PKI comparison.
- **Ed25519 primitive.** S. Josefsson, I. Liusvaara. Edwards-Curve Digital Signature Algorithm (EdDSA). RFC 8032, RFC Editor, 2017. [doi:10.17487/RFC8032](https://doi.org/10.17487/RFC8032). The signature-function reference for the model’s key certifications.
- **JWK thumbprints.** M. Jones, N. Sakimura. JSON Web Key (JWK) Thumbprint. RFC 7638, RFC Editor, 2015. [doi:10.17487/RFC7638](https://doi.org/10.17487/RFC7638). Defines the canonical public-key thumbprint used by the model’s certification signatures. The abbreviated identifiers on screen remain display labels.
- **Ed25519 JWK representation.** I. Liusvaara. CFRG Elliptic Curve Diffie-Hellman (ECDH) and Signatures in JSON Object Signing and Encryption (JOSE). RFC 8037, RFC Editor, 2017. [doi:10.17487/RFC8037](https://doi.org/10.17487/RFC8037). Defines the OKP public-key members used to represent Ed25519 keys and compute their JWK thumbprints.
- **ECDSA fallback signatures.** National Institute of Standards and Technology (US). Digital Signature Standard (DSS). FIPS 186-5, NIST, 2023. [doi:10.6028/NIST.FIPS.186-5](https://doi.org/10.6028/NIST.FIPS.186-5). The ECDSA signature specification for the model’s P-256 fallback when Ed25519 is unavailable.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [PKI Chain](https://systemslibrarian.github.io/crypto-lab-pki-chain/)
- [Ed25519 Forge](https://systemslibrarian.github.io/crypto-lab-ed25519-forge/)
- [SSH Handshake](https://systemslibrarian.github.io/crypto-lab-ssh-handshake/)
- [Merkle Vault](https://systemslibrarian.github.io/crypto-lab-merkle-vault/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
