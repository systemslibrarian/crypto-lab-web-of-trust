"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import json
import unittest
from collections import Counter

from kit_checks import ROOT, FrameChecks, oracle, run_game

CASES = json.loads((ROOT / "fixtures" / "scenarios.json").read_text(encoding="utf-8"))["cases"]


class WebOfTrustTests(FrameChecks, unittest.TestCase):
    EXERCISE = "which-keys-are-valid"
    SOLUTION = STARTER = "which_keys_are_valid.py"
    # This program counts the signatures of people whose own key is not valid.
    CONTROL = (' and one["signer"] in valid}', "}")
    WRONG_ITEMS = (1, 0, "True", None, [True])

    def test_scenarios_worked_out_by_hand_are_reproduced(self):
        for one in CASES:
            with self.subTest(one["why"]):
                self.assertEqual([outcome.answer for outcome in oracle.run_lab(one["info"])], one["valid"])
                self.assertEqual([reading[0] for reading in oracle.read_scenario(one["info"])], one["valid"])
                game = oracle.create_game(self.EXERCISE, one["info"])
                self.assertEqual(self.program()(run_game.open_oracle(game)[0]), one["valid"])

    def test_four_more_careless_programs_never_win(self):
        for change in ((' if one["signed_with_key_of"] == one["signer"]]', "]"),
                       ('len(marginal) >= info["marginals_needed"]', "marginal"),
                       ('len(marginal) >= info["marginals_needed"]', "False"),
                       ('range(info["max_depth"])', 'range(len(info["people"]))')):
            careless = self.program(*change)
            self.assertFalse(any(run_game.play(careless, self.EXERCISE).won for _ in range(15)))

    def test_every_scenario_makes_sense_and_all_answers_are_equally_likely(self):
        answers = Counter()
        for _ in range(250):
            info = oracle.draw_scenario()
            self.assertEqual(list(info["owner_trust"]), info["people"])
            self.assertIn(info["marginals_needed"], (2, 3))
            self.assertTrue(2 <= info["max_depth"] < len(info["people"]))
            pairs = [(one["signer"], one["subject"]) for one in info["certifications"]]
            self.assertEqual(len(pairs), len(set(pairs)))
            forged = [one for one in info["certifications"] if one["signed_with_key_of"] != one["signer"]]
            self.assertEqual(len(forged), 6)
            for one in info["certifications"]:
                self.assertNotEqual(one["signer"], one["subject"])
                self.assertIn(one["subject"], oracle.PEOPLE)
            for one in forged:
                self.assertNotIn(one["signed_with_key_of"], (one["signer"], one["subject"], "You"))
                self.assertNotEqual(one["signer"], "You")
            readings = oracle.read_scenario(info)
            for careless in range(1, 6):
                self.assertTrue(any(one[0] != one[careless] for one in readings))
            answers[tuple(one[0] for one in readings)] += 1
        # C(8,3) + C(8,4) + C(8,5) = 182 lists, 1.4 games each on average, and 56 of them have three True.
        # So 77 of 250 games on average have three True, and 7 is one deviation.
        self.assertGreater(len(answers), 105)
        self.assertLess(max(answers.values()), 13)
        self.assertTrue(40 < sum(count for one, count in answers.items() if sum(one) == 3) < 115)

    def test_a_signature_verifies_only_for_its_key_and_its_message(self):
        private, public = oracle.new_key()
        signature = oracle.sign(private, b"a message")
        self.assertTrue(oracle.verify(public, b"a message", signature))
        self.assertFalse(oracle.verify(public, b"another message", signature))
        self.assertFalse(oracle.verify(oracle.new_key()[1], b"a message", signature))
        self.assertFalse(oracle.verify(public, b"a message", (signature[0], signature[1] + 1)))
        self.assertEqual((pow(2, oracle.Q, oracle.P), pow(3, oracle.P - 1, oracle.P), pow(3, oracle.Q - 1, oracle.Q)), (1, 1, 1))


if __name__ == "__main__":
    unittest.main()
