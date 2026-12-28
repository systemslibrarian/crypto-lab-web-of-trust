import starter from '../python/starters/which_keys_are_valid.py?raw';
import solution from '../python/solutions/which_keys_are_valid.py?raw';
import { mountScenarioPanel } from './challenge/panel';
import { createWhichKeysGame } from './challenge/which-keys-are-valid';

export function mountWebOfTrustChallenge(panel: HTMLElement): void {
  mountScenarioPanel(panel, {
    lab: 'web-of-trust',
    level: 'Intermediate',
    goal: 'Predict which keys are valid for you, from your own trust settings and a set of signatures of which some are forged.',
    intro:
      'In the exhibits above you changed one setting at a time and watched the result. Now every game brings a new group of people, new trust settings, a new quorum and new signatures, and some signatures are forged. You write the rule that decides which keys you may believe. Then the lab makes real keys and real signatures, checks every signature and walks the web of trust, and your rule has to agree with it for all eight keys.',
    rules:
      'Every game has new trust settings, a new quorum, a new depth limit and new signatures. At least 3 keys are valid and at least 3 are not. There are 182 possible lists of answers and all are equally likely, so guessing wins about 1 game in 182. You win a game when all 8 predictions are right. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.',
    exercise: {
      id: 'which-keys-are-valid',
      label: 'Which keys are valid?',
      description:
        'Eight people and you have keys, and people have signed the keys of others. You have set how much you trust each owner, how many marginal signatures a key needs, and how deep a chain may go. Your program must decide for each of the eight people whether the key is valid from your point of view.',
      inputHint:
        'Return a list of 8 answers, in the order of the people: True if the key is valid for you, False if not.',
      apiHint:
        'def predict(scenario) -> list[bool]. Call scenario.info() with nothing between the parentheses. It returns a dictionary. "me" is your own name and "people" is the list of the eight other names. "owner_trust" gives "full", "marginal" or "none" for each of them. "marginals_needed" and "max_depth" are your two limits. "certifications" is a list of signatures. Each one has "signer", the name that it claims, "subject", the person whose key is signed, and "signed_with_key_of", the person whose private key really made it.',
      explanation:
        'The success rate is the percentage of fresh scenarios for which all eight predictions were right. The result is about the trust rule of this lab, with its quorum and its depth limit. It does not show that a valid key belongs to an honest person, or that the people who signed really checked anything.',
      card: {
        construction:
          'Your own key is valid at depth 0. A key becomes valid at the next depth when you signed it, when one person with full trust signed it, or when enough different people with marginal trust signed it. A signer helps only if the signer’s own key became valid at a smaller depth. After the last depth that you allow, no more keys become valid.',
        game: 'Every person gets a real key pair. A forged certification claims to be by one person, but it was signed with the key of another person. The lab checks every signature before it counts it.',
        budget: 'Reading the scenario is free, and you may do it up to 8 times. You get one list of answers per game.',
        predict:
          'A program counts every genuine signature by a person whom you trust, and it does not ask whether that person’s own key is valid. Before you run anything, decide whether it accepts too many keys, too few, or both.',
        notes: [
          'Owner trust and key validity are different things. You can trust an owner fully and still not know whether you have the owner’s real key.',
          'The trust "none" does not make a key invalid. It only means that signatures by this person do not help others.',
          'This game has no revoked keys.',
        ],
        links: [
          { href: 'https://doi.org/10.17487/RFC9580', label: 'OpenPGP' },
          { href: 'https://doi.org/10.1007/978-3-642-23822-2_27', label: 'Investigating the OpenPGP Web of Trust' },
        ],
      },
      starter,
      solution,
      solutionTitle: 'Go outward from your own key, one depth at a time.',
      prediction: 'Every fresh game is won: 100% success.',
      solutionExplanation:
        'The program first leaves out the forged signatures. Then it starts with your own key and works in rounds, one round for each depth. In every round it looks at each person and counts only the signers whose own key was valid before the round began. One signature by you or by a person with full trust is enough. Otherwise it needs enough different people with marginal trust. The new keys are added after the round, so every key gets its right depth, and the program stops at your limit. A program that does not ask whether a signer’s own key is valid is wrong in every game here: it believes signatures that may come from anybody.',
      createGame: () => createWhichKeysGame(),
    },
    returnShape:
      'In this lab, <code>predict(scenario)</code> returns a list of 8 answers, for example <code>return [True, False, False, True, False, True, False, False]</code>.',
    classroom: {
      steps: [
        'Run the starter without changing it. Take one scenario, draw the people as dots and the genuine signatures as arrows.',
        'Find the keys at depth 1 and depth 2 on paper. Write down your eight answers.',
        'Finish the program and compare your measured success with your prediction.',
        'Change the solution so that it also counts forged signatures. Find a key that it accepts wrongly and name the forged signature.',
        'Suppose that one person with full trust signs keys without checking them. Say which keys in your drawing you would accept wrongly, and which setting would limit the damage.',
      ],
      handIn: 'Hand in your program, your drawing, the exported results and your answers to the last two steps.',
    },
  });
}
