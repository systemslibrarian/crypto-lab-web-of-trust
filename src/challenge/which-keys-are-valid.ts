/**
 * Challenge game: which keys are valid for you?
 *
 * Every game has new trust settings, a new quorum, a new depth limit and new signatures, and some
 * signatures are forged. The student predicts for eight people whether the key is valid. Then the
 * lab makes real keys and real signatures and asks its own trust engine.
 */
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import { Keyring, computeValidity, type Certification, type KeyValidity, type TrustLevel } from '../engine';
import { createScenarioGame, drawAnswers, pick, randomBelow, shuffled, yesOrNo, type Outcome } from './scenario-game';

const ME = 'You';
export const PEOPLE = ['Alice', 'Bob', 'Carol', 'Dave', 'Eve', 'Frank', 'Grace', 'Heidi'] as const;
/** At least this many keys are valid, and at least this many are not. */
const LEAST = 3;

/** A signature in the name of `signer`. It is forged when another person's key made it. */
export type Signed = { signer: string; subject: string; signed_with_key_of: string };
export type Scene = {
  me: string;
  people: string[];
  owner_trust: Record<string, TrustLevel>;
  marginals_needed: number;
  max_depth: number;
  certifications: Signed[];
};

export const rules = yesOrNo({
  exercise: 'which-keys-are-valid',
  noun: 'key',
  shape: 'True if the key is valid for you, False if not.',
  yes: 'that this key is valid',
  no: 'that this key is not valid',
});

/* ---------- The trust rule on paper ---------- */

/** What a careless reader forgets. The right reader forgets nothing. */
interface Slips {
  readonly forgedCounts?: boolean;
  readonly signerNeedNotBeValid?: boolean;
  readonly oneMarginalIsEnough?: boolean;
  readonly marginalsNeverCount?: boolean;
  readonly noDepthLimit?: boolean;
}

/** The depth of every valid key. */
function walk({ owner_trust, marginals_needed, max_depth, certifications }: Omit<Scene, 'me' | 'people'>, slips: Slips = {}): Map<string, number> {
  const usable = certifications.filter((one) => slips.forgedCounts || one.signed_with_key_of === one.signer);
  const depthOf = new Map<string, number>([[ME, 0]]);
  const limit = slips.noDepthLimit ? PEOPLE.length : max_depth;
  for (let depth = 1; depth <= limit; depth += 1) {
    const found = PEOPLE.filter((person) => {
      if (depthOf.has(person)) return false;
      const signers = new Set(usable.filter((one) => one.subject === person && (slips.signerNeedNotBeValid || depthOf.has(one.signer))).map((one) => one.signer));
      const levels = [...signers].map((signer) => (signer === ME ? 'full' : owner_trust[signer]));
      const marginals = levels.filter((level) => level === 'marginal').length;
      if (levels.includes('full')) return true;
      if (slips.oneMarginalIsEnough) return marginals > 0;
      return !slips.marginalsNeverCount && marginals >= marginals_needed;
    });
    if (found.length === 0) break;
    for (const person of found) depthOf.set(person, depth);
  }
  return depthOf;
}

const CARELESS: Readonly<Record<string, Slips>> = {
  forgedSignaturesCount: { forgedCounts: true },
  theSignersOwnKeyIsNotChecked: { signerNeedNotBeValid: true },
  oneMarginalIsEnough: { oneMarginalIsEnough: true },
  marginalsNeverCount: { marginalsNeverCount: true },
  theDepthLimitIsForgotten: { noDepthLimit: true },
};

export interface Reading { readonly right: boolean[]; readonly careless: Readonly<Record<string, boolean[]>> }
/** Decide every key on paper: the right answers, and those of five careless readers. */
export function readScene(scene: Scene): Reading {
  const read = (slips?: Slips) => {
    const depthOf = walk(scene, slips);
    return scene.people.map((person) => depthOf.has(person));
  };
  return { right: read(), careless: Object.fromEntries(Object.entries(CARELESS).map(([name, slips]) => [name, read(slips)])) };
}

/* ---------- Drawing a scenario ---------- */

/** You sign some marginal friends, who sign one more key together. Almost all of the rest is random. */
function drawCandidate(needed: number, withStranger: boolean): Scene {
  const order = shuffled(PEOPLE);
  const friends = order.slice(0, needed);
  const target = order[needed]!;
  const [known, wanting] = order.slice(needed + 1) as [string, string];
  const owner_trust: Record<string, TrustLevel> = {};
  for (const person of PEOPLE) owner_trust[person] = pick(['full', 'full', 'marginal', 'none'] as const);
  for (const friend of friends) owner_trust[friend] = 'marginal';
  const pairs: [string, string][] = [...friends.map((friend): [string, string] => [ME, friend]), ...friends.map((friend): [string, string] => [friend, target])];
  if (withStranger) {
    // You know that this key is real, but you do not trust its owner. The signature must not help.
    owner_trust[known] = 'none';
    pairs.push([ME, known], [known, wanting], ...friends.slice(1).map((friend): [string, string] => [friend, wanting]));
  }
  const taken = new Set(pairs.map((pair) => pair.join('>')));
  const left = PEOPLE.flatMap((signer) => PEOPLE.filter((subject) => signer !== subject && !taken.has(`${signer}>${subject}`)).map((subject) => ({ signer, subject })));
  const certifications: Signed[] = pairs.map(([signer, subject]) => ({ signer, subject, signed_with_key_of: signer }));
  shuffled(left).slice(0, 14).forEach(({ signer, subject }, place) => {
    const forger = pick(PEOPLE.filter((person) => person !== signer && person !== subject));
    certifications.push({ signer, subject, signed_with_key_of: place < 6 ? forger : signer });
  });
  // A limit that stops at least one key: the deepest one could be reached without the limit.
  const facts = { owner_trust, marginals_needed: needed, max_depth: PEOPLE.length, certifications };
  const deepest = Math.max(...walk(facts).values());
  return { me: ME, people: [...PEOPLE], ...facts, max_depth: deepest > 2 ? 2 + randomBelow(deepest - 2) : 2, certifications: shuffled(certifications) };
}

/** Draw the answers first, then a scenario that has them and that catches all careless readers. */
export function drawScene(): Scene {
  const answers = drawAnswers(PEOPLE.length, LEAST);
  const wanted = answers.filter(Boolean).length;
  // Three friends and the key that they sign make four valid keys, so a quorum of three needs at least four True.
  const needed = wanted === 3 ? 2 : 2 + randomBelow(2);
  const withStranger = wanted >= needed + 2 && randomBelow(3) > 0;
  for (;;) {
    const scene = drawCandidate(needed, withStranger);
    if (walk(scene).size !== 1 + wanted) continue;
    const { right, careless } = readScene(scene);
    if (Object.values(careless).some((one) => one.join() === right.join())) continue;
    // Give the names out again, so that every answer stands where it was drawn.
    const yes = shuffled(PEOPLE.filter((_, place) => answers[place]));
    const no = shuffled(PEOPLE.filter((_, place) => !answers[place]));
    const names = new Map<string, string>([[ME, ME], ...PEOPLE.map((person, place): [string, string] => [person, (right[place] ? yes : no).pop()!])]);
    const name = (person: string) => names.get(person)!;
    const trust = new Map(PEOPLE.map((person) => [name(person), scene.owner_trust[person]!]));
    return {
      ...scene,
      owner_trust: Object.fromEntries(PEOPLE.map((person) => [person, trust.get(person)!])),
      certifications: scene.certifications.map((one) => ({ signer: name(one.signer), subject: name(one.subject), signed_with_key_of: name(one.signed_with_key_of) })),
    };
  }
}

/* ---------- Running it ---------- */

interface Checked { readonly signer: string; readonly subject: string; readonly ok: boolean }

/** One sentence from what the engine reported. For an invalid key it says which rule stopped it. */
function explain(person: string, scene: Scene, verdicts: ReadonlyMap<string, KeyValidity>, checked: readonly Checked[]): string {
  const { owner_trust, marginals_needed, max_depth } = scene;
  const { valid, depth, viaFull, viaMarginal } = verdicts.get(person)!;
  if (valid) {
    if (viaFull.includes(ME)) return `You signed the key of ${person} yourself, so it is valid at depth 1.`;
    if (viaFull[0]) return `${viaFull[0]}, who has a valid key and your full trust, signed the key of ${person}, so it is valid at depth ${depth}.`;
    return `${viaMarginal.length} people with valid keys and marginal trust signed the key of ${person}, so it is valid at depth ${depth}.`;
  }
  const about = checked.filter((one) => one.subject === person);
  const forged = about.find((one) => !one.ok);
  const note = forged ? ` A signature in the name of ${forged.signer} did not verify.` : '';
  const counted = about.filter((one) => one.ok && verdicts.get(one.signer)!.valid && (one.signer === ME || owner_trust[one.signer] !== 'none'));
  if (counted.length === 0) return `Nobody with a valid key and your trust signed the key of ${person}, so it is not valid.${note}`;
  if (counted.length >= marginals_needed || counted.some((one) => one.signer === ME || owner_trust[one.signer] === 'full')) {
    return `The key of ${person} would be valid only at depth ${max_depth + 1}, but your limit is ${max_depth}.${note}`;
  }
  return `Only ${counted.length} of the ${marginals_needed} marginal signatures that are needed ${counted.length === 1 ? 'counts' : 'count'} for the key of ${person}, so it is not valid.${note}`;
}

/** Make real keys and real signatures in a keyring of the game's own, then ask the trust engine. */
export async function runScene(scene: Scene): Promise<Outcome<boolean>[]> {
  const ring = new Keyring();
  for (const name of [scene.me, ...scene.people]) await ring.createIdentity(name);
  for (const one of scene.certifications) {
    // The person who really signs makes a real signature. Then it claims to be by `signer`.
    const made = await ring.certify(one.signed_with_key_of, one.subject);
    if ('error' in made) throw new Error(made.error);
    const claimed: Certification = { ...made, signerName: one.signer };
    ring.certs[ring.certs.length - 1] = claimed;
  }
  const verdicts = await computeValidity(ring, {
    me: scene.me,
    ownerTrust: new Map(Object.entries(scene.owner_trust)),
    policy: { marginalsNeeded: scene.marginals_needed, maxDepth: scene.max_depth },
  });
  const checked = await Promise.all(ring.certs.map(async (cert): Promise<Checked> => ({ signer: cert.signerName, subject: cert.subjectName, ok: await ring.verifyCert(cert) })));
  return scene.people.map((person) => {
    const { valid, depth } = verdicts.get(person)!;
    return { answer: valid, why: explain(person, scene, verdicts, checked), evidence: { valid, depth: valid ? depth : null } };
  });
}

/** One fresh game for the browser Challenge. */
export function createWhichKeysGame(scene: Scene = drawScene()): StudentGame<boolean[]> {
  return createScenarioGame(rules, {
    info: structuredClone(scene),
    names: scene.people.map((person) => `the key of ${person}`),
    run: () => runScene(scene),
  });
}
