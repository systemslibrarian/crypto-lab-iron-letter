# crypto-lab-iron-letter

## What It Is

Iron Letter is a browser-based demo of a lab-local ECIES-style P-256 profile and RSA-OAEP hybrid encryption built on Web Crypto. The Iron Letter profile combines ECDH, HKDF-SHA256 and AES-256-GCM, while RSA-2048 and RSA-4096 use RSA-OAEP with SHA-256, MGF1-SHA-256 and an empty label to wrap a fresh 32-byte AES-256-GCM content key. The lab generates RSA keys with exponent 65537. Web Crypto supplies the randomness for key generation, OAEP and the IV. The selected RSA tab supplies the modulus size to parse the lab-local envelope and checks that the imported key matches. The RSA envelope carries no version or suite identifier. Use it for classroom round trips in the matching tab. Anyone can seal to the recipient’s public key. In the receiver workflow, the corresponding private key derives or unwraps the AES content key. The sender also has that content key during sealing. Anyone who obtains it can open the AES-GCM ciphertext.

Bob’s successful open shows that the envelope authenticated under the derived content key. Anyone with Bob’s public key can seal a fresh letter to him. To identify the sender, a messaging protocol also needs evidence tied to the sender’s identity. The P-256 and RSA message envelopes use lab-local byte layouts. Use only generated teaching keys in the private-key export controls. URLs, logs, browser scripts and extensions can expose exported key material.

### Iron Letter ECIES-style P-256 profile

The message-sealing profile uses a fresh P-256 ephemeral key and Web Crypto
point import. ECDH returns 32 bytes. HKDF-SHA256 uses 32 zero salt bytes
and derives a 32-byte AES key. Its info is the ASCII string
`iron-letter-ecies-v2`, followed by the four-byte header and the exact
65-byte uncompressed encodings of the ephemeral and recipient public keys,
in that order. The fixed salt is public. AES-256-GCM uses a random 12-byte
IV, empty associated data and a 16-byte tag. Never repeat a GCM nonce with
the same key. The workbench creates a fresh ephemeral key and IV for each seal. The envelope carries the ephemeral public key. The private key stays local to sealing. [Web Crypto Level 2 §6](https://www.w3.org/TR/webcrypto/#security-considerations) explains why dropping the browser key reference provides no guarantee of key material erasure.

The lab-local base64url envelope starts with bytes `49 4c 02 01` (Iron Letter,
version 2, P-256 suite 1), then the 65-byte ephemeral public key, the IV, and
the ciphertext and tag. The recipient public key is reconstructed from the
coordinates of the classroom private key, which the lab already supports
importing and exporting. The header and both public keys are bound through
HKDF. Old unversioned P-256 envelopes must be resealed. The RSA envelopes
keep their existing lab-local format. ECDH on its own does not authenticate either party.
See [RFC 5869 §§2–3](https://www.rfc-editor.org/rfc/rfc5869.html) and
[NIST SP 800-38D §§7–8](https://csrc.nist.gov/pubs/sp/800/38/d/final).

The separate **5G identity** tab applies the same broad public-key idea to a different and specifically defined job: concealing the subscriber digits of an IMSI-based permanent subscriber identifier before 5G authentication. It runs ECIES **Profile A** with fresh X25519, ANSI X9.63 KDF/SHA-256, AES-128-CTR, and an eight-byte HMAC-SHA-256 tag. These are not the P-256/HKDF/AES-GCM parameters of Iron Letter's message-sealing workbench. The field display distinguishes protected MSIN from clear home-network and routing information, then compares Profile A with the null scheme and an emergency Identity Response. It models the identity-concealment step, not a complete 5G NAS encoder or a conformant mobile-network implementation.

It is built as a scaffolded two-party workbench: keygen mints distinct keypairs for **Alice** (sender), **Bob** (recipient), and **Eve** (an eavesdropper). The workbench prefills Bob's public key. Alice can enter another recipient's public key before sealing, and a one-click "open with Eve's wrong key" button shows rejection at the AES-GCM tag check for P-256 and at OAEP key unwrap for RSA. For ECIES it renders an **ECDH convergence panel** that shows both sides — `ephemeral private × Bob public` and `Bob private × ephemeral public` — computing the *identical* 32-byte shared secret (all real WebCrypto derivations), which then flows through HKDF into the AES key. Beyond that passive failure, the ECIES tab lets you **mount an active man-in-the-middle**: Eve substitutes her own ECDH public key on the wire, Alice seals to it, and the panel prints the two secrets side by side — Alice's `ephemeral private × the key she was handed` against Bob's `Bob private × ephemeral public` — byte-compared and *different*, while Eve's real AES-GCM decrypt recovers Alice's plaintext and (optionally) re-seals her own words to Bob's genuine key, which Bob opens with every check passing. Re-running the identical attack against a channel where Bob's key arrives signed by his ECDSA identity key aborts it: the verification returns false, Alice never seals, and a control verification over Bob's genuine key returns true in the same run to prove the check is not simply rejecting everything. Each run creates fresh ECDSA identity keys. The simulation gives Alice Bob’s trusted identity public key for that run and the signature covers Bob’s raw ECDH public-key bytes. Authenticating the identity key initially and managing its expiration, revocation or rotation are outside the exercise. Ciphertext is mapped onto a color-coded **byte-layout strip** (version and suite header ‖ ephemeral key ‖ IV ‖ ciphertext+tag for ECIES; wrapped AES key ‖ IV ‖ ciphertext and tag for RSA), and jargon (ECDH, HKDF, OAEP, SPKI/PKCS8, ephemeral, base64url, symmetric-equivalent bits) carries inline glossary tooltips. Teaching clarity is layered on top of the real cryptography.

The 5G panel uses the fixed six-digit MCC/MNC 274012 from the annex vector. It accepts one to nine invented MSIN digits under the 15-digit total IMSI limit in [ETSI TS 123 003 §2.2](https://www.etsi.org/deliver/etsi_ts/123000_123099/123003/15.11.00_60/ts_123003v151100p.pdf#page=19). The IMSI-only Profile A receiver accepts a 1–5 byte encrypted MSIN within a 41–45 byte scheme output. The byte bound does not apply to other SUPI formats.

The test suite checks fixed decryption fixtures for this lab’s ECIES-style P-256, RSA-2048, and RSA-4096 formats. The RSA fixtures and the archived unversioned P-256 fixture first appeared in [the hardening commit](https://github.com/systemslibrarian/crypto-lab-iron-letter/commit/ae3cc6bf072a24a012a4e694274bfd38cff9ff46), which records the fixed inputs and expected plaintexts. Those original fixtures have no recorded generation procedure. The version 2 P-256 fixture was sealed independently with Node’s HKDF and AES-GCM primitives; the archived fixture now checks the explicit version boundary. The browser’s startup self-check instead creates fresh keys and runs ordinary ECIES-style P-256 and RSA-2048 round trips. The separate SUCI tests check the published ETSI Annex C.4.3.1 Profile A vector.

## When to Use It

- Use it to teach or compare asymmetric envelope-encryption designs, because it shows ECIES P-256 and RSA-OAEP metrics side by side under the same runtime conditions.
- Use it for client-side experimentation with WebCrypto key generation and ciphertext formats, because all cryptographic operations happen locally in the browser.
- Use it to demonstrate shareable public-key workflows. The URL and QR code carry Alice’s public key and the selected algorithm. Opening the link fills the recipient field with that public key in place of the local Bob default. Confirm the owner through a trusted source before sealing.
- Use the 5G identity tab to examine which subscription fields are concealed by SUCI Profile A, what remains visible, and why the null-scheme cases do not promise confidentiality.
- Do not use it as-is for production key management or compliance-sensitive systems, because it is a demo app and does not provide hardened operational controls.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-iron-letter](https://systemslibrarian.github.io/crypto-lab-iron-letter/)**

Each algorithm tab keeps changes to the Open fields in page memory when you switch tabs or seal another letter. Use **Reset Open fields** to restore Bob’s current private key and the latest seal. Reloading clears the workbench drafts.

The demo lets you generate keypairs, seal messages, and open ciphertext for ECIES P-256, RSA-2048, and RSA-4096. Each algorithm tab is a two-party workbench: generate Alice/Bob/Eve keypairs, seal a letter to Bob's pre-filled public key, open it with Bob's private key, and then try Eve's wrong key to see decryption rejected. For ECIES the convergence panel uses Bob’s generated key and a separate ephemeral key to show both sides deriving the same shared secret. Each seal uses a fresh ephemeral key and the currently entered recipient. Opening uses the currently entered private key. The sealed envelope is shown as a labeled byte-layout strip above its raw base64. Below that, the man-in-the-middle exhibit runs the active attack on demand — with a toggle for whether Eve merely reads the letter or rewrites it — and a second button re-runs it against a signed-key channel so you can see the authentication step, and only the authentication step, stop it. You can inspect timing and size metrics and compare public-key and ciphertext characteristics in the comparison view. The Compare tab's **Run Benchmark** button generates a keypair for each algorithm and reports the median and observed range of 25 Seal and 25 Open operations per algorithm, and compares the exported byte counts separately from the estimated classical security strengths. [NIST SP 800-57 Part 1 Rev. 5, Table 2](https://doi.org/10.6028/NIST.SP.800-57pt1r5) places P-256 at about 128 bits and RSA-2048 at about 112 bits. The P-256 public key is a 65-byte uncompressed point in this lab, while RSA public keys are exported as SPKI DER. Private keys in all three workbenches are exported as PKCS #8 DER. It also includes controls for copying share URLs, copying ciphertext, and generating QR codes for public-key share URLs in all three workbenches. The QR encodes the same public URL as Copy share URL, including Alice’s public key and the workbench algorithm. Sharing these bytes does not authenticate the key’s owner. [DENSO WAVE’s capacity table](https://www.qrcode.com/en/about/version.html) shows why a longer URL can require a larger QR symbol.

In the 5G identity tab, enter synthetic subscriber digits and choose Profile A or the null scheme. Profile A generates a fresh ephemeral key for every click, encrypts the packed subscriber digits and computes the truncated MAC; the simulated home network verifies and recovers the digits. Turn on bit tampering to see the MAC reject an altered scheme output. The emergency option represents the narrower condition in ETSI §6.12.2: registration for emergency services **followed by an Identity Request**, where the UE uses the null scheme for its Identity Response. When the home-network public key or scheme list has not been provisioned, §6.12.2 also specifies the null scheme. Repeat Profile A with the same synthetic digits to compare the ephemeral public keys. A change demonstrates fresh key generation in those runs. Radio unlinkability depends on the wider protocol and what an observer can see, including the clear home-network and routing fields. Successful Profile A recovery shows that the receiver could open that scheme output with the configured key. Network and subscriber authentication belong to a separate procedure such as 5G AKA. [Basin et al. (2018), §2.2](https://people.inf.ethz.ch/rsasse/pub/5G-CCS18.pdf#page=3) describes its participants and authentication flow.

Fresh ephemeral keys randomize new Profile A encryptions. Replay protection, legacy-network fallback and whether responses reveal information about a chosen subscriber identifier depend on the wider protocol. [Khan, Dowling and Martin (2018), §3.2](https://doi.org/10.1109/TrustCom/BigDataSE.2018.00149) discusses these limits of identity concealment.

The Compare benchmark samples one recipient key generation per algorithm. It seals the same 70 UTF-8 bytes 25 times and opens the last resulting envelope 25 times. The table shows medians and observed minima and maxima. The benchmark uses separate keys and envelopes. When the table shows workbench results, the Seal and Open rows each give the size of the envelope used for that operation. Changing an Open field clears its previous measurement. Binary envelope sizes include framing where present, the ephemeral public key or wrapped AES key, IV, ciphertext and tag. The copyable base64url representation has a different length. Browser, device and load affect the timings.

## What Can Go Wrong

- A GCM nonce must be unique for a given key. The lab generates a random IV and a fresh ephemeral key for each P-256 envelope.
- Encrypting to an unauthenticated public key invites a man-in-the-middle who substitutes their own key — the recipient's key must be bound to a verified identity. The ECIES tab lets you mount this attack for real and then watch a signature check defeat it.
- Anyone with the recipient’s public key can encrypt a new letter. To authenticate the sender with a signature, verify the signed bytes and obtain a trusted binding between the verification key and that sender. See [NIST SP 800-89 §§5–7](https://csrc.nist.gov/pubs/sp/800/89/final).
- ECIES and RSA-OAEP depend on matching curve/KDF/AEAD and padding parameters between sender and recipient — a mismatch causes decryption failure or weakened security.
- Use classroom keys only. The workbench exposes exportable private-key bytes in the browser. Scripts or extensions can read them, and the clipboard, URLs or logs can retain copies. The share URL and QR code carry public material.
- A protected SUCI does not conceal the home-network identifier or routing indicator; null-scheme output copies the identifier bytes unchanged. Identity concealment alone does not prevent every tracking technique or authenticate a base station. Profile A relies on classical X25519 and gives no post-quantum confidentiality guarantee. Its eight-byte HMAC tag limits protection against guessed tags to the transmitted 64 bits, independent of the full HMAC key length (ETSI TS 133 501 §C.3.4.1). The example's generated home-network keys are local teaching keys, never a real operator's provisioning.

## Real-World Usage

- Hybrid encryption (a public-key wrap of a symmetric content key) is how real systems seal data — PGP/GPG, S/MIME, age, and JOSE/JWE all follow this pattern.
- ECIES-style schemes underpin encrypted messaging and many wallet/blockchain encryption flows.
- RSA-OAEP key wrapping appears in document encryption and KMS envelope encryption. Legacy TLS RSA key exchange instead used RSAES-PKCS1-v1_5 ([RFC 5246 §7.4.7.1](https://datatracker.ietf.org/doc/html/rfc5246#section-7.4.7.1)).
- The ECC-versus-RSA key-size and performance trade-off shown here drives real protocol and platform choices, especially on constrained or high-volume systems.
- 5G SUCI protects the permanent subscriber identifier before authentication when a non-null protection scheme is used. The authoritative parameters and public implementers' test data are [ETSI TS 133 501 V19.7.0 (August 2026), §6.12.2 and Annex C](https://www.etsi.org/deliver/etsi_ts/133500_133599/133501/19.07.00_60/ts_133501v190700p.pdf). `src/__tests__/suci.test.ts` reproduces the official Annex C.4.3.1 Profile A key derivation, ciphertext, and MAC, and checks fresh X25519 round trips, wrong home keys, and tampered output rejection.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-iron-letter
cd crypto-lab-iron-letter
npm install
npm run dev
```

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original DHIES paper.** Michel Abdalla, Mihir Bellare and Phillip Rogaway. The Oracle Diffie-Hellman Assumptions and an Analysis of DHIES. Topics in Cryptology — CT-RSA 2001, LNCS 2020, Springer, 2001. [doi:10.1007/3-540-45353-9_12](https://doi.org/10.1007/3-540-45353-9_12). Analyses DHIES, the Diffie-Hellman integrated encryption scheme that ECIES carries over to elliptic curves: a fresh Diffie-Hellman value is hashed into keys that encrypt and authenticate the message, the pattern behind the lab's ECIES-style P-256 profile.
- **ECIES-style key derivation.** H. Krawczyk and P. Eronen. HMAC-based Extract-and-Expand Key Derivation Function (HKDF). RFC 5869, RFC Editor, 2010. [doi:10.17487/RFC5869](https://doi.org/10.17487/RFC5869). Defines the extract-and-expand component used by the local profile.
- **AES-GCM message protection.** M J Dworkin. Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC. NIST SP 800-38D, 2007. [doi:10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D). Defines authenticated encryption with associated data for the payload-protection component.
- **P-256 domain parameters.** Lily Chen, Dustin Moody, Andrew Regenscheid, Angela Robinson, Karen Randall. Recommendations for Discrete Logarithm-based Cryptography: Elliptic Curve Domain Parameters. NIST SP 800-186, 2023. [doi:10.6028/NIST.SP.800-186](https://doi.org/10.6028/NIST.SP.800-186). Defines the P-256 domain parameters used by the lab-local ECDH envelope. HKDF and GCM define separate key-derivation and authenticated-encryption components; the complete envelope remains a lab-local format.
- **Signed key exchange against the man in the middle.** Whitfield Diffie, Paul C. van Oorschot and Michael J. Wiener. Authentication and Authenticated Key Exchanges. Designs, Codes and Cryptography 2(2), 1992. [doi:10.1007/BF00124891](https://doi.org/10.1007/BF00124891). Introduces the Station-to-Station protocol, in which the parties sign the exchanged Diffie-Hellman values so that a substituted key is caught; the man-in-the-middle exhibit shows the same defence when Bob's key arrives signed by his ECDSA identity key and Eve's substitution fails verification.
- **Original OAEP paper.** Mihir Bellare and Phillip Rogaway. Optimal Asymmetric Encryption. Advances in Cryptology — EUROCRYPT '94, LNCS 950, Springer, 1995. [doi:10.1007/BFb0053428](https://doi.org/10.1007/BFb0053428). Introduces OAEP, the randomized padding applied before the RSA operation in RSA-OAEP, which the RSA-2048 and RSA-4096 tabs use to wrap the AES content key.
- **RSA-OAEP key wrapping.** K. Moriarty (ed.), B. Kaliski, J. Jonsson and A. Rusch. PKCS #1: RSA Cryptography Specifications Version 2.2. RFC 8017, RFC Editor, 2016. [doi:10.17487/RFC8017](https://doi.org/10.17487/RFC8017). Defines the RSA-OAEP encryption component used to wrap the content key.
- **Chosen-ciphertext attack on RSA-OAEP as standardized.** James Manger. A Chosen Ciphertext Attack on RSA Optimal Asymmetric Encryption Padding (OAEP) as Standardized in PKCS #1 v2.0. Advances in Cryptology — CRYPTO 2001, LNCS 2139, Springer, 2001. [doi:10.1007/3-540-44647-8_14](https://doi.org/10.1007/3-540-44647-8_14). A chosen-ciphertext attack on RSA-OAEP as PKCS #1 v2.0 standardized it, the padding the RSA tabs use; read it to see why a decryptor must not let an attacker tell its OAEP decoding failures apart.
- **Identity confidentiality in 5G.** Haibat Khan, Benjamin Dowling and Keith M. Martin. Identity Confidentiality in 5G Mobile Telephony Systems. Security Standardisation Research (SSR 2018), Springer, 2018. [doi:10.1007/978-3-030-04762-7_7](https://doi.org/10.1007/978-3-030-04762-7_7). Studies how 5G keeps the permanent subscriber identity confidential, the job SUCI Profile A does in the 5G identity tab.

<!-- END GENERATED FURTHER READING -->

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [RSA Forge](https://systemslibrarian.github.io/crypto-lab-rsa-forge/)
- [Curve Lens](https://systemslibrarian.github.io/crypto-lab-curve-lens/)
- [DH MITM](https://systemslibrarian.github.io/crypto-lab-diffie-hellman-mitm/)
- [Envelope KMS](https://systemslibrarian.github.io/crypto-lab-envelope-kms/)
- [IBE Gate](https://systemslibrarian.github.io/crypto-lab-ibe-gate/)
- [ElGamal Plain](https://systemslibrarian.github.io/crypto-lab-elgamal-plain/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
