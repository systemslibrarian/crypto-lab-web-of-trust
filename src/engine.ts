// engine.ts — a model of the PGP/OpenPGP Web of Trust using REAL signatures
// via Web Crypto. Each identity has a signing keypair. Users sign each OTHER's
// keys (certifications). Whether YOU should trust a key is then computed from
// the GnuPG-style trust model:
//   * owner-trust: how much you trust a key's owner to vouch for others
//     (full / marginal / none) — this is YOUR opinion, not cryptographic.
//   * a key is VALID if it is signed by >= 1 fully-trusted introducer, OR by
//     >= `marginalsNeeded` marginally-trusted introducers, within `maxDepth`.
//   * all certifications are REAL signatures and are verified before counting.
// This is NOT the OpenPGP packet format; it models the trust logic faithfully.

const enc = new TextEncoder();

// Prefer Ed25519; fall back to ECDSA P-256 if the runtime lacks it. The choice
// is resolved lazily in init() the first time we touch the keyring, because
// probing WebCrypto requires an async generateKey() call.
let ALGO: EcKeyGenParams | { name: 'Ed25519' };
let SIGN: AlgorithmIdentifier | EcdsaParams;
let usingEd = true;

async function init(): Promise<void> {
    if (ALGO) return;
    try {
        const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, [
            'sign',
            'verify',
        ])) as CryptoKeyPair;
        void kp;
        ALGO = { name: 'Ed25519' };
        SIGN = { name: 'Ed25519' };
        usingEd = true;
    } catch {
        ALGO = { name: 'ECDSA', namedCurve: 'P-256' };
        SIGN = { name: 'ECDSA', hash: 'SHA-256' };
        usingEd = false;
    }
}

export function signingAlgoName(): string {
    return usingEd ? 'Ed25519' : 'ECDSA P-256';
}

function b64(buf: ArrayBuffer): string {
    const u = new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
    return btoa(s);
}
function unb64(s: string): Uint8Array {
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}

export type TrustLevel = 'full' | 'marginal' | 'none';

export interface Identity {
    name: string;
    publicKeyJwk: JsonWebKey;
    /**
     * The full 32-byte SHA-256 JWK thumbprint digest, encoded as hexadecimal.
     * Certification and revocation payloads bind to this value.
     */
    keyDigest: string;
    /**
     * The first 8 bytes of `keyDigest`, retained only as a deliberately short
     * display identifier. It is never used as a cryptographic key binding.
     */
    fingerprint: string;
}

interface PrivateIdentity extends Identity {
    privateKey: CryptoKey;
}

// A certification: signer asserts "this key really belongs to <subjectName>".
export interface Certification {
    signerName: string;
    subjectName: string;
    signatureB64: string;
}

/**
 * Canonicalise the required public JWK members exactly as RFC 7638 requires.
 * RFC 8037 defines the OKP member set used by Ed25519; RFC 7638 defines the EC
 * member set used by the P-256 fallback. Optional JWK metadata is deliberately
 * excluded so equivalent public keys have the same thumbprint.
 */
function jwkThumbprintInput(jwk: JsonWebKey): string {
    if (jwk.kty === 'OKP' && jwk.crv && jwk.x) {
        return JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x });
    }
    if (jwk.kty === 'EC' && jwk.crv && jwk.x && jwk.y) {
        return JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
    }
    throw new Error(`Unsupported public JWK for thumbprint: ${jwk.kty ?? 'missing kty'}`);
}

export async function jwkThumbprintDigest(jwk: JsonWebKey): Promise<string> {
    const canonicalJwk = jwkThumbprintInput(jwk);
    const digest = await crypto.subtle.digest('SHA-256', enc.encode(canonicalJwk) as BufferSource);
    return Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
}

/**
 * A deliberately SHORT key identifier: the first 8 bytes of the full SHA-256
 * JWK thumbprint digest.
 *
 * This is not the size of a real fingerprint and must not be read as one.
 * RFC 4880 §12.2 makes a V4 fingerprint the full 160-bit (20-byte) SHA-1 of the
 * public-key packet, and RFC 9580 gives V6 keys a 32-byte SHA-256 fingerprint.
 * Eight bytes is the size of an OpenPGP *Key ID* — the low-order 64 bits of the
 * fingerprint — and RFC 4880 explicitly warns that Key IDs can collide.
 *
 * The truncation is kept for display, and labelled in the UI, because short identifiers
 * colliding is itself part of the Web of Trust story: the Evil 32 project found
 * a colliding 32-bit key ID for every key in the WoT strong set, and somebody
 * later uploaded all of them to the keyservers. Showing a short ID beside a note on why short IDs are
 * not identities teaches more than silently printing 20 bytes nobody reads.
 */
// the bytes a certification signs: subject name + subject public key
function certBytes(subject: Identity): Uint8Array {
    return enc.encode(`certify:${subject.name}:${subject.keyDigest}`);
}

// Public-facing view of the payload `certify` signs. Same bytes as the
// private certBytes() helper; exposed so the UI can show users exactly what
// went under the signing key.
export function certifyPayloadBytes(subject: Identity): Uint8Array {
    return certBytes(subject);
}

// Bytes signed by a self-revocation of a key. The owner signs this payload
// with the key they wish to retire; verification must succeed under that
// same key, which is how the engine knows the owner actually authorised it.
function revokeKeyBytes(subject: Identity): Uint8Array {
    return enc.encode(`revoke-key:${subject.name}:${subject.keyDigest}`);
}

// Bytes signed by a certifier revoking their OWN earlier certification of a
// subject. Verifies under the signer's key.
function revokeCertBytes(signer: Identity, subject: Identity): Uint8Array {
    return enc.encode(`revoke-cert:${signer.name}->${subject.name}:${subject.keyDigest}`);
}

export type RevocationType = 'key' | 'cert';

// A revocation: either an owner retires their own key, or a certifier
// retracts a single certification they previously issued. Both are real
// signatures; the trust walk ignores any cert blocked by a verifying
// revocation.
export interface Revocation {
    type: RevocationType;
    // For type='key', signerName === subjectName (self-revocation).
    // For type='cert', signerName is the original certifier.
    signerName: string;
    subjectName: string;
    signatureB64: string;
}

export class Keyring {
    private people = new Map<string, PrivateIdentity>();
    certs: Certification[] = [];
    revocations: Revocation[] = [];

    async createIdentity(name: string): Promise<Identity> {
        if (!name) throw new Error('Identity name must not be empty.');
        if (this.people.has(name)) throw new Error(`Identity already exists: ${name}`);
        await init();
        const kp = (await crypto.subtle.generateKey(ALGO, true, ['sign', 'verify'])) as CryptoKeyPair;
        const publicKeyJwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
        const keyDigest = await jwkThumbprintDigest(publicKeyJwk);
        const fingerprint = keyDigest.slice(0, 16);
        const id: PrivateIdentity = { name, publicKeyJwk, keyDigest, fingerprint, privateKey: kp.privateKey };
        this.people.set(name, id);
        return { name, publicKeyJwk, keyDigest, fingerprint };
    }

    identity(name: string): Identity | undefined {
        const p = this.people.get(name);
        if (!p) return undefined;
        return { name: p.name, publicKeyJwk: p.publicKeyJwk, keyDigest: p.keyDigest, fingerprint: p.fingerprint };
    }

    allNames(): string[] {
        return [...this.people.keys()];
    }

    // signer certifies subject's key (a real signature)
    async certify(signerName: string, subjectName: string): Promise<Certification | { error: string }> {
        const signer = this.people.get(signerName);
        const subject = this.people.get(subjectName);
        if (!signer || !subject) return { error: 'Unknown identity.' };
        await init();
        const sig = await crypto.subtle.sign(SIGN, signer.privateKey, certBytes(subject) as BufferSource);
        const cert: Certification = { signerName, subjectName, signatureB64: b64(sig) };
        this.certs.push(cert);
        return cert;
    }

    // verify a single certification's signature is real and valid
    async verifyCert(cert: Certification): Promise<boolean> {
        return verifyCert(this, cert);
    }

    // Owner retires their own key. The signature is produced with the very
    // key being revoked, which is the only way the engine accepts the
    // assertion as authentic. Once verified, any certification originating
    // from this key is ignored by computeValidity.
    async revokeKey(name: string): Promise<Revocation | { error: string }> {
        const owner = this.people.get(name);
        if (!owner) return { error: 'Unknown identity.' };
        await init();
        const sig = await crypto.subtle.sign(SIGN, owner.privateKey, revokeKeyBytes(owner) as BufferSource);
        const rev: Revocation = { type: 'key', signerName: name, subjectName: name, signatureB64: b64(sig) };
        this.revocations.push(rev);
        return rev;
    }

    // Certifier retracts their earlier certification of `subjectName`. The
    // signature is produced under the certifier's key. computeValidity will
    // drop the matching certification from the input set.
    async revokeCert(signerName: string, subjectName: string): Promise<Revocation | { error: string }> {
        const signer = this.people.get(signerName);
        const subject = this.people.get(subjectName);
        if (!signer || !subject) return { error: 'Unknown identity.' };
        await init();
        const sig = await crypto.subtle.sign(
            SIGN,
            signer.privateKey,
            revokeCertBytes(signer, subject) as BufferSource,
        );
        const rev: Revocation = {
            type: 'cert',
            signerName,
            subjectName,
            signatureB64: b64(sig),
        };
        this.revocations.push(rev);
        return rev;
    }

    async verifyRevocation(rev: Revocation): Promise<boolean> {
        return verifyRevocation(this, rev);
    }
}


/** Only public records and verification are needed to compute a verdict. */
export interface PublicTrustView {
    readonly certs: Certification[];
    readonly revocations: Revocation[];
    identity(name: string): Identity | undefined;
    allNames(): string[];
    verifyCert(cert: Certification): Promise<boolean>;
    verifyRevocation(rev: Revocation): Promise<boolean>;
}

/** An independent copy, with no signing key or reference to the issuing ring. */
export class PublicKeyring implements PublicTrustView {
    private people: Map<string, Identity>;
    private certificates: Certification[];
    private received: Revocation[];
    constructor(source: PublicTrustView) {
        this.people = new Map(source.allNames().map(name => [name, structuredClone(source.identity(name)!)]));
        this.certificates = structuredClone(source.certs);
        this.received = structuredClone(source.revocations);
    }
    get certs(): Certification[] { return structuredClone(this.certificates); }
    get revocations(): Revocation[] { return structuredClone(this.received); }
    identity(name: string): Identity | undefined { return structuredClone(this.people.get(name)); }
    allNames(): string[] { return [...this.people.keys()]; }
    verifyCert(cert: Certification): Promise<boolean> { return verifyCert(this, cert); }
    verifyRevocation(rev: Revocation): Promise<boolean> { return verifyRevocation(this, rev); }
    async receive(rev: Revocation): Promise<'accepted' | 'duplicate' | 'rejected'> {
        // Snapshot before awaiting so the verified bytes are the stored bytes.
        const copy = structuredClone(rev);
        if (!await this.verifyRevocation(copy)) return 'rejected';
        if (this.received.some(r => r.type === copy.type && r.signerName === copy.signerName &&
            r.subjectName === copy.subjectName && r.signatureB64 === copy.signatureB64)) return 'duplicate';
        this.received.push(copy);
        return 'accepted';
    }
}

async function verifyCert(view: PublicTrustView, cert: Certification): Promise<boolean> {
        const signer = view.identity(cert.signerName);
        const subject = view.identity(cert.subjectName);
        if (!signer || !subject) return false;
        try {
            await init();
            const key = await crypto.subtle.importKey('jwk', signer.publicKeyJwk, ALGO, false, ['verify']);
            return await crypto.subtle.verify(
                SIGN,
                key,
                unb64(cert.signatureB64) as BufferSource,
                certBytes(subject) as BufferSource,
            );
        } catch {
            return false;
        }
    }
async function verifyRevocation(view: PublicTrustView, rev: Revocation): Promise<boolean> {
        if (rev.type !== 'key' && rev.type !== 'cert') return false;
        // A key revocation is valid only when the key owner signs for itself. Without this
        // structural check, a third party could sign the target's revocation payload and be
        // accepted as that target's revoker — a cryptographically valid signature over the
        // right bytes, by the wrong identity.
        if (rev.type === 'key' && rev.signerName !== rev.subjectName) return false;
        const signer = view.identity(rev.signerName);
        const subject = view.identity(rev.subjectName);
        if (!signer || !subject) return false;
        try {
            await init();
            const key = await crypto.subtle.importKey('jwk', signer.publicKeyJwk, ALGO, false, ['verify']);
            const bytes =
                rev.type === 'key' ? revokeKeyBytes(subject) : revokeCertBytes(signer, subject);
            return await crypto.subtle.verify(
                SIGN,
                key,
                unb64(rev.signatureB64) as BufferSource,
                bytes as BufferSource,
            );
        } catch {
            return false;
        }
    }

// --- trust computation -----------------------------------------------------
export interface TrustPolicy {
    marginalsNeeded: number; // how many marginal introducers = one valid key (GnuPG default 3)
    maxDepth: number; // how far trust may chain (GnuPG default 5)
}

export interface TrustQuery {
    me: string; // the name of "you" (your key is your ultimate anchor)
    ownerTrust: Map<string, TrustLevel>; // YOUR trust in each owner as an introducer
    policy: TrustPolicy;
}

export interface KeyValidity {
    name: string;
    valid: boolean;
    reason: string;
    depth: number; // shortest validation depth from you
    viaFull: string[]; // fully-trusted introducers who signed it
    viaMarginal: string[]; // marginally-trusted introducers who signed it
    /**
     * The owner published a self-revocation that verifies under this key.
     * Such a key is never `valid`, no matter who has certified it — RFC 4880
     * §5.2.1 on signature type 0x20: "A revoked key is not to be used."
     */
    revoked: boolean;
}

// Compute which keys are VALID from your point of view. Only certifications
// that VERIFY cryptographically are counted. A key is valid if reachable from
// you through introducers you trust, per the policy, within maxDepth.
//
// Revocations (additive, post-Appendix-A): before walking trust, any
// certification whose signer's key has been revoked, or whose specific
// (signer→subject) edge has been retracted by the signer, is dropped from
// the input set. The trust math itself is unchanged — only the universe of
// certifications it operates on shrinks.
export async function computeValidity(
    ring: PublicTrustView,
    query: TrustQuery,
): Promise<Map<string, KeyValidity>> {
    // keep only real, verifying certifications
    const certs = ring.certs;
    const goodCerts: Certification[] = [];
    for (const c of certs) {
        if (await ring.verifyCert(c)) goodCerts.push(c);
    }

    // Compute revocation sets. Each revocation is itself a signature that
    // must verify before it takes effect.
    const revokedKeys = new Set<string>();
    const revokedEdges = new Set<string>();
    for (const r of ring.revocations) {
        if (!(await ring.verifyRevocation(r))) continue;
        if (r.type === 'key') revokedKeys.add(r.subjectName);
        else revokedEdges.add(`${r.signerName}=>${r.subjectName}`);
    }

    // Filter out certs whose signer's key has been revoked, and certs whose
    // specific edge has been retracted. NOTE: revoking YOUR OWN key would
    // disable your ability to act as an introducer; we intentionally do not
    // short-circuit `me` here so the consequence is visible in the output.
    //
    // Simplification worth naming: this drops EVERY certification made by a
    // revoked key. RFC 4880 §5.2.3.23 makes that depend on the revocation
    // reason — a key revoked as compromised taints its past signatures, while
    // one merely superseded or retired leaves them valid. This model has no
    // reason codes, so it takes the conservative branch for all revocations.
    const usableCerts = goodCerts.filter(
        (c) => !revokedKeys.has(c.signerName) && !revokedEdges.has(`${c.signerName}=>${c.subjectName}`),
    );

    const result = new Map<string, KeyValidity>();

    // A revoked key is not valid, full stop. RFC 4880 §5.2.1 defines signature
    // type 0x20 (key revocation) as "calculated directly on the key being
    // revoked. A revoked key is not to be used." Certifications pointing AT a
    // revoked key therefore cannot rescue it: the owner has retired it, and no
    // amount of third-party vouching overrides the owner's own signed statement.
    //
    // This is separate from dropping certifications made BY a revoked key
    // (handled above via `usableCerts`). One is "you may not use this key";
    // the other is "this key may not vouch for others".
    for (const name of revokedKeys) {
        result.set(name, {
            name,
            valid: false,
            reason:
                'Key revoked by its owner (self-revocation verifies under this key). RFC 4880 §5.2.1: a revoked key is not to be used, whoever else has certified it.',
            depth: -1,
            viaFull: [],
            viaMarginal: [],
            revoked: true,
        });
    }

    // your own key is ultimately valid at depth 0 — unless you revoked it
    if (!revokedKeys.has(query.me)) {
        result.set(query.me, { name: query.me, valid: true, reason: 'Your own key (ultimate trust).', depth: 0, viaFull: [], viaMarginal: [], revoked: false });
    }

    // iteratively expand validity up to maxDepth. A signer can confer validity
    // only if THEIR key is already valid AND you assign them owner-trust.
    // iteratively expand validity up to maxDepth. Each pass uses only the keys
    // that were valid BEFORE the pass began (snapshot), so a key validated in
    // pass N is at depth N and cannot also confer validity within the same pass.
    for (let depth = 1; depth <= query.policy.maxDepth; depth++) {
        const validBefore = new Set([...result.entries()].filter(([, v]) => v.valid).map(([k]) => k));
        let changed = false;
        for (const subject of ring.allNames()) {
            if (result.has(subject) && result.get(subject)!.valid) continue;
            if (revokedKeys.has(subject)) continue; // a revoked key can never become valid

            const fulls = new Set<string>();
            const marginals = new Set<string>();
            for (const c of usableCerts) {
                if (c.subjectName !== subject) continue;
                if (!validBefore.has(c.signerName)) continue; // signer valid in a PRIOR layer
                // You (the anchor) are an implicit fully-trusted introducer for keys
                // you personally sign; otherwise use your assigned owner-trust.
                const t = c.signerName === query.me ? 'full' : query.ownerTrust.get(c.signerName) ?? 'none';
                if (t === 'full') fulls.add(c.signerName);
                else if (t === 'marginal') marginals.add(c.signerName);
            }

            const valid = fulls.size >= 1 || marginals.size >= query.policy.marginalsNeeded;
            if (valid) {
                const fullsArr = Array.from(fulls);
                const marginalsArr = Array.from(marginals);
                const reason = fullsArr.length
                    ? `Signed by fully-trusted ${fullsArr.join(', ')}.`
                    : `Signed by ${marginalsArr.length} marginally-trusted introducers (need ${query.policy.marginalsNeeded}).`;
                result.set(subject, { name: subject, valid: true, reason, depth, viaFull: fullsArr, viaMarginal: marginalsArr, revoked: false });
                changed = true;
            }
        }
        if (!changed) break;
    }

    // Say why a key is not valid. A signature that did not verify or that was
    // revoked is named as such, and is never counted as one of the signers.
    const whyNotValid = (name: string): string => {
        const signersIn = (list: readonly Certification[]) => [
            ...new Set(list.filter((c) => c.subjectName === name).map((c) => c.signerName)),
        ];
        if (signersIn(certs).length === 0) return 'No certifications — unknown key.';
        const notes = [
            ...signersIn(certs.filter((c) => !goodCerts.includes(c))).map(
                (signer) => ` The signature in the name of ${signer} did not verify.`,
            ),
            ...signersIn(goodCerts.filter((c) => !usableCerts.includes(c))).map((signer) =>
                revokedKeys.has(signer)
                    ? ` The key of ${signer} is revoked, so its certification does not count.`
                    : ` The certification by ${signer} was revoked.`,
            ),
        ].join('');
        const signers = signersIn(usableCerts);
        if (signers.length === 0) return `No certification counts.${notes}`;
        const withValidKey = signers.filter((signer) => result.get(signer)?.valid);
        const trustIn = (signer: string) => (signer === query.me ? 'full' : query.ownerTrust.get(signer) ?? 'none');
        const marginals = withValidKey.filter((signer) => trustIn(signer) === 'marginal').length;
        const { marginalsNeeded, maxDepth } = query.policy;
        if (marginals >= marginalsNeeded || withValidKey.some((signer) => trustIn(signer) === 'full')) {
            return `The signatures are enough, but the key would be valid only at depth ${maxDepth + 1}, and maxDepth is ${maxDepth}.${notes}`;
        }
        if (marginals > 0) return `Only ${marginals} of the ${marginalsNeeded} marginal signatures needed.${notes}`;
        const because = withValidKey.length
            ? 'no signer has both a valid key and your owner-trust'
            : 'no trusted path reaches them';
        return `Signed by ${signers.join(', ')}, but ${because}.${notes}`;
    };

    // anything still unset is not valid
    for (const name of ring.allNames()) {
        if (!result.has(name)) {
            const reason = whyNotValid(name);
            result.set(name, { name, valid: false, reason, depth: -1, viaFull: [], viaMarginal: [], revoked: false });
        }
    }

    return result;
}

export function shortFp(fp: string): string {
    return fp.toUpperCase().match(/.{1,4}/g)?.join(' ') ?? fp;
}
