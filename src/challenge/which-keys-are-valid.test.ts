import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/scenarios.json';
import { createWhichKeysGame, drawScene, readScene, runScene, type Scene } from './which-keys-are-valid';

/** Scenarios with answers worked out by hand. The Python kit reproduces the same file. */
const byHand = fixture.cases as unknown as { why: string; info: Scene; valid: boolean[] }[];

/** A student's program, written again here from the rules of the game. */
const judge = ({ me, people, owner_trust, marginals_needed, max_depth, certifications }: Scene, asksForAValidSigner = true): boolean[] => {
  let valid = new Set([me]);
  for (let round = 0; round < max_depth; round += 1) {
    const next = new Set(valid);
    for (const person of people) {
      let points = 0;
      for (const one of certifications) {
        if (one.subject !== person || one.signed_with_key_of !== one.signer) continue;
        if (asksForAValidSigner && !valid.has(one.signer)) continue;
        if (one.signer === me || owner_trust[one.signer] === 'full') points += marginals_needed;
        else if (owner_trust[one.signer] === 'marginal') points += 1;
      }
      if (points >= marginals_needed) next.add(person);
    }
    valid = next;
  }
  return people.map((person) => valid.has(person));
};

describe('Which keys are valid Challenge', () => {
  it('reproduces every scenario that was worked out by hand, with real signatures', async () => {
    expect(byHand).toHaveLength(7);
    for (const { why, info, valid } of byHand) {
      expect((await runScene(info)).map((one) => one.answer), why).toEqual(valid);
      expect(readScene(info).right, why).toEqual(valid);
    }
  });

  it('gives the program the scenario and nothing about the outcome', async () => {
    const { info } = byHand[6]!;
    expect(await createWhichKeysGame(info).oracles.info!(null)).toEqual(info);
  });

  it('is won in fresh games by walking the web, and never without asking for valid signers', async () => {
    for (let trial = 0; trial < 5; trial += 1) {
      const scene = drawScene();
      const game = createWhichKeysGame(scene);
      const info = await game.oracles.info!(null) as unknown as Scene;
      expect(await game.finish(game.parseResult(judge(info)))).toMatchObject({ won: true, title: 'All 8 predictions are right' });
      const careless = createWhichKeysGame(scene);
      const lost = await careless.finish(careless.parseResult(judge(info, false)));
      expect(lost.won).toBe(false);
      expect(lost.detail).toMatch(/^Your program predicted that this key is valid\. .*(so it is not valid|but your limit is \d)\./);
    }
  });

  it('draws the 182 lists of answers, and all five careless rules fail every time', () => {
    const lists = new Set<string>();
    for (let draw = 0; draw < 500; draw += 1) {
      const scene = drawScene();
      const { right, careless } = readScene(scene);
      const valid = right.filter(Boolean).length;
      expect(valid >= 3 && valid <= 5).toBe(true);
      expect(scene.max_depth).toBeGreaterThanOrEqual(2);
      for (const [reader, answers] of Object.entries(careless)) expect(answers, reader).not.toEqual(right);
      lists.add(right.join());
    }
    // 500 draws from 182 equally likely lists give about 170 different ones, and fewer than 150 less
    // than once in a million runs.
    expect(lists.size).toBeGreaterThanOrEqual(150);
  }, 60_000);

  it('says which rule made each key valid or stopped it', async () => {
    const { info } = byHand[6]!;
    const whys = (await runScene(info)).map((one) => one.why);
    expect(whys[0]).toBe('You signed the key of Alice yourself, so it is valid at depth 1.');
    expect(whys[2]).toBe('2 people with valid keys and marginal trust signed the key of Carol, so it is valid at depth 2.');
    expect(whys[3]).toBe('Carol, who has a valid key and your full trust, signed the key of Dave, so it is valid at depth 3.');
    expect(whys[4]).toBe('The key of Eve would be valid only at depth 4, but your limit is 3.');
    expect(whys[5]).toBe('Only 1 of the 2 marginal signatures that are needed counts for the key of Frank, so it is not valid. A signature in the name of Bob did not verify.');
    expect(whys[6]).toBe('Nobody with a valid key and your trust signed the key of Grace, so it is not valid.');
  });
});
