/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/which-keys-are-valid.ts';
export const testFile = 'src/challenge';

const frame = 'src/challenge/scenario-game.ts';
const byHand = "reproduces every scenario that was worked out by hand, with real signatures";

export const mutations = [
  // The win and lose check.
  { name: 'a game with a wrong prediction is won', owner: 'is won only when every prediction is right', file: frame,
    before: 'won: right === cases.length',
    after: 'won: right >= cases.length - 1' },
  { name: 'a wrong prediction counts as right', owner: "is won only when every prediction is right", file: frame,
    before: "prediction === answer,",
    after: "prediction !== answer," },
  // The lab's own outcome.
  { name: "every signature is really made by the person it names", owner: byHand,
    before: "ring.certify(one.signed_with_key_of, one.subject)",
    after: "ring.certify(one.signer, one.subject)" },
  { name: "one marginal signature too few is enough", owner: byHand,
    before: "marginalsNeeded: scene.marginals_needed,",
    after: "marginalsNeeded: scene.marginals_needed - 1," },
  { name: "the depth limit is one too large", owner: byHand,
    before: "maxDepth: scene.max_depth }",
    after: "maxDepth: scene.max_depth + 1 }" },
];
