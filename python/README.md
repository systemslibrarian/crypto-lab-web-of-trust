# Web of Trust Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-web-of-trust/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/which_keys_are_valid.py` and read it. It prints your settings and who signed whom.
2. Run it. It says that no key is valid, so it wins no games yet.

   ```sh
   python3 run_game.py starters/which_keys_are_valid.py
   ```

3. Decide for each person whether the key is valid for you.

On Windows, type `py` instead of `python3`.

## The exercise

You and eight other people have keys. People sign the keys of others. You have set how much you trust
each owner, how many marginal signatures a key needs, and how long a chain may be. Which keys are valid
for you?

`scenario.info()` returns a dictionary:

| Name | Value |
| --- | --- |
| `me` | your own name, always `You`. Your key is valid at depth 0. |
| `people` | the list of the eight other names |
| `owner_trust` | for each of the eight names `full`, `marginal` or `none` |
| `marginals_needed` | how many marginal signatures make a key valid |
| `max_depth` | the highest depth at which a key can still become valid |
| `certifications` | a list of signatures on keys |

Each certification is a dictionary:

| Name | Value |
| --- | --- |
| `subject` | the person whose key is signed |
| `signer` | the person in whose name the signature is |
| `signed_with_key_of` | the person whose private key really made the signature |

The rules are the rules of the page:

- Only a signature that verifies under the key of its `signer` counts.
- It counts only if the signer's own key is already valid, at a smaller depth.
- One signature by you or by somebody with `full` trust is enough. Otherwise the key needs
  `marginals_needed` signatures by different people with `marginal` trust.
- A key that becomes valid gets the next depth. You sign at depth 0, so the keys that you sign yourself
  are at depth 1.

`predict(scenario)` must return a list of eight answers, in the same order as `people`: `True` if the key
is valid for you, `False` if not.

You win a game when all eight answers are right. At least three keys are valid and at least three are
not. Guessing wins about 1 game in 182. You may call `scenario.info()` up to 8 times per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario.
The private keys stay in the other process, and the signatures are made and checked only after your
answer is in. Your program may use 4 seconds for each game. An error, a broken rule or more time than that
ends the whole run, and the stopped game is not a win and not a loss.

## One difference from the page

The page signs with Ed25519. Python has no signatures of its own, so this kit has a small Schnorr
signature in a 768-bit group. A signature still verifies only under the key that made it and only for the
person it was made for, so the right answers are the same. The group is far too small for real use.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the scenarios, the signatures and the trust rule.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, the separate process and small helper functions. You do not need
  to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it to protect real messages. Real
systems should use a maintained and reviewed program such as GnuPG.
