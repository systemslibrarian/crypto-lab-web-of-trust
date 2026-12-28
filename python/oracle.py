"""The Web of Trust game: your settings, eight other people, and the signatures between their keys.

Your job is to predict which of the eight keys are valid from your point of view.

This file is a separate Python version of the game on the page. The page signs with Ed25519. Python's
standard library has no signatures, so this kit has a small Schnorr signature. A signature still
verifies only under the key that made it, and only for the person it was made for.
"""

import hashlib
import secrets

from labkit.scenario import Game, Outcome, Round, draw_answers, shuffled, yes_or_no

EXERCISES = ("which-keys-are-valid",)
ME = "You"
PEOPLE = ["Alice", "Bob", "Carol", "Dave", "Eve", "Frank", "Grace", "Heidi"]
LEAST = 3  # at least this many keys are valid, and at least this many are not

RULES = yes_or_no("key", "True if the key is valid for you, False if not.",
                  "that this key is valid", "that this key is not valid")


# ---------- A small Schnorr signature ----------

# The 768-bit group of RFC 2409, section 6.1: P and Q = (P - 1) / 2 are prime, and 2 has order Q.
# This size is fine for a game. It is too small to protect anything real.
P = int("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF", 16)
Q = (P - 1) // 2
G = 2


def _challenge(commitment, public, message):
    data = commitment.to_bytes(96, "big") + public.to_bytes(96, "big") + message
    return int.from_bytes(hashlib.sha256(data).digest(), "big")


def new_key():
    """Return (private, public)."""
    private = 1 + secrets.randbelow(Q - 1)
    return private, pow(G, private, P)


def sign(private, message):
    nonce = 1 + secrets.randbelow(Q - 1)
    commitment = pow(G, nonce, P)
    return commitment, (nonce + _challenge(commitment, pow(G, private, P), message) * private) % Q


def verify(public, message, signature):
    commitment, answer = signature
    return pow(G, answer, P) == commitment * pow(public, _challenge(commitment, public, message), P) % P


# ---------- The trust rule ----------

def walk(certifications, owner_trust, marginals_needed, max_depth, signature_ok=None, needs_valid_signer=True,
         full_is_enough=("full",)):
    """Return {name: depth} for every valid key. The last three arguments make the careless versions."""
    signature_ok = signature_ok or (lambda one: one["signed_with_key_of"] == one["signer"])
    depth_of = {ME: 0}
    for depth in range(1, max_depth + 1):
        found = []
        for person in PEOPLE:
            if person in depth_of:
                continue
            signers = {one["signer"] for one in certifications if one["subject"] == person and signature_ok(one)
                       and (one["signer"] in depth_of or not needs_valid_signer)}
            levels = ["full" if signer == ME else owner_trust[signer] for signer in signers]
            if any(level in full_is_enough for level in levels) or levels.count("marginal") >= marginals_needed:
                found.append(person)
        if not found:
            break
        depth_of.update({person: depth for person in found})
    return depth_of


def read_scenario(info):
    """Decide every key on paper. For each person: the right answer, and the careless ones."""
    facts, limit = (info["certifications"], info["owner_trust"], info["marginals_needed"]), info["max_depth"]
    readings = (walk(*facts, limit),
                walk(*facts, limit, signature_ok=lambda one: True),         # counts forged signatures
                walk(*facts, limit, needs_valid_signer=False),              # does not ask whether the signer's own key is valid
                walk(*facts, limit, full_is_enough=("full", "marginal")),   # one marginal signature is enough
                walk(*facts[:2], len(PEOPLE) + 1, limit),                   # marginal signatures never count
                walk(*facts, len(PEOPLE)))                                  # forgets the depth limit
    return [tuple(person in reading for reading in readings) for person in PEOPLE]


# ---------- Drawing a scenario ----------

def _random_scenario(needed, with_stranger):
    """You sign some marginal friends, who sign one more key together. Almost all of the rest is random."""
    order = shuffled(PEOPLE)
    friends, target, others = order[:needed], order[needed], order[needed + 1:]
    trust = {person: secrets.choice(("full", "full", "marginal", "none")) for person in PEOPLE}
    trust.update({friend: "marginal" for friend in friends})
    pairs = [(ME, friend) for friend in friends] + [(friend, target) for friend in friends]
    if with_stranger:
        # You know that this key is real, but you do not trust its owner. The signature must not help.
        known, wanting = others[:2]
        trust[known] = "none"
        pairs += [(ME, known), (known, wanting)] + [(friend, wanting) for friend in friends[1:]]
    left = [(signer, subject) for signer in PEOPLE for subject in PEOPLE if signer != subject and (signer, subject) not in pairs]
    certifications = [{"signer": signer, "subject": subject, "signed_with_key_of": signer} for signer, subject in pairs]
    for number, (signer, subject) in enumerate(shuffled(left)[:14]):
        forger = secrets.choice([person for person in PEOPLE if person not in (signer, subject)])
        certifications.append({"signer": signer, "subject": subject, "signed_with_key_of": forger if number < 6 else signer})
    # A limit that stops at least one key: the deepest one could be reached without the limit.
    deepest = max(walk(certifications, trust, needed, len(PEOPLE)).values())
    limit = 2 + secrets.randbelow(deepest - 2) if deepest > 2 else 2
    return {"me": ME, "people": list(PEOPLE), "owner_trust": trust, "marginals_needed": needed,
            "max_depth": limit, "certifications": shuffled(certifications)}


def draw_scenario():
    """Draw the answers first, then a scenario that has them and that catches all careless answers."""
    answers = draw_answers(len(PEOPLE), LEAST)
    # Three friends and the key that they sign make four valid keys, so a quorum of three needs at least four True.
    needed = 2 if sum(answers) == 3 else 2 + secrets.randbelow(2)
    with_stranger = sum(answers) >= needed + 2 and secrets.randbelow(3) > 0
    while True:
        info = _random_scenario(needed, with_stranger)
        if len(walk(info["certifications"], info["owner_trust"], needed, info["max_depth"])) != 1 + sum(answers):
            continue
        readings = read_scenario(info)
        right = [one[0] for one in readings]
        if any(right == [one[rule] for one in readings] for rule in range(1, 6)):
            continue
        yes = shuffled([person for person, answer in zip(PEOPLE, answers) if answer])
        no = shuffled([person for person, answer in zip(PEOPLE, answers) if not answer])
        name = {person: (yes if valid else no).pop() for person, valid in zip(PEOPLE, right)}
        name[ME] = ME
        trust = {name[person]: level for person, level in info["owner_trust"].items()}
        info["owner_trust"] = {person: trust[person] for person in PEOPLE}
        info["certifications"] = [{part: name[person] for part, person in one.items()} for one in info["certifications"]]
        return info


# ---------- Running it ----------

def _statement(subject, public):
    """What a certification signs: the person's name together with that person's public key."""
    return f"certify:{subject}:".encode() + hashlib.sha256(public.to_bytes(96, "big")).digest()


def _reason(person, info, checked, depth_of):
    trust, limit = info["owner_trust"], info["max_depth"]
    good = [one["signer"] for one, ok in checked if ok and one["subject"] == person]
    forged = [one["signer"] for one, ok in checked if not ok and one["subject"] == person]
    level = {signer: "full" if signer == ME else trust[signer] for signer in good}
    depth = depth_of.get(person)
    if depth is not None:
        used = [signer for signer in good if depth_of.get(signer, limit) < depth]
        if ME in used:
            return f"You signed the key of {person} yourself, so it is valid at depth 1."
        full = [signer for signer in used if level[signer] == "full"]
        if full:
            return f"{full[0]}, who has a valid key and your full trust, signed the key of {person}, so it is valid at depth {depth}."
        marginal = [signer for signer in used if level[signer] == "marginal"]
        return f"{len(marginal)} people with valid keys and marginal trust signed the key of {person}, so it is valid at depth {depth}."
    note = f" A signature in the name of {forged[0]} did not verify." if forged else ""
    counted = [signer for signer in good if signer in depth_of and level[signer] != "none"]
    if any(level[signer] == "full" for signer in counted) or len(counted) >= info["marginals_needed"]:
        return f"The key of {person} would be valid only at depth {limit + 1}, but your limit is {limit}.{note}"
    if not counted:
        return f"Nobody with a valid key and your trust signed the key of {person}, so it is not valid.{note}"
    return (f"Only {len(counted)} of the {info['marginals_needed']} marginal signatures that are needed count for the key of "
            f"{person}, so it is not valid.{note}")


def run_lab(info):
    """Make real keys and real signatures, check every signature, then walk the web of trust."""
    keys = {person: new_key() for person in [ME, *info["people"]]}
    checked = []
    for one in info["certifications"]:
        statement = _statement(one["subject"], keys[one["subject"]][1])
        signature = sign(keys[one["signed_with_key_of"]][0], statement)
        checked.append((one, verify(keys[one["signer"]][1], statement, signature)))
    genuine = {id(one) for one, ok in checked if ok}
    depth_of = walk(info["certifications"], info["owner_trust"], info["marginals_needed"], info["max_depth"],
                    signature_ok=lambda one: id(one) in genuine)
    return [Outcome(person in depth_of, _reason(person, info, checked, depth_of)) for person in info["people"]]


def create_game(exercise, info=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    info = info or draw_scenario()
    return Game(RULES, Round(info, [f"the key of {person}" for person in info["people"]], lambda: run_lab(info)))
