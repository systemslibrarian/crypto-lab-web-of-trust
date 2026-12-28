def predict(scenario) -> list[bool]:
    info = scenario.info()
    me, trust = info["me"], info["owner_trust"]

    # A forged signature was made with somebody else's key. It does not verify, so leave it out.
    genuine = [one for one in info["certifications"] if one["signed_with_key_of"] == one["signer"]]

    valid = {me}  # at depth 0, only your own key is valid
    for depth in range(info["max_depth"]):
        # Find the next layer. Only signers whose own key is already valid can help.
        found = set()
        for person in info["people"]:
            signers = {one["signer"] for one in genuine if one["subject"] == person and one["signer"] in valid}
            full = [signer for signer in signers if signer == me or trust[signer] == "full"]
            marginal = [signer for signer in signers if signer != me and trust[signer] == "marginal"]
            # One full signer is enough. Otherwise enough marginal signers have to agree.
            if full or len(marginal) >= info["marginals_needed"]:
                found.add(person)
        valid |= found  # after the loop, so that every key gets the right depth

    return [person in valid for person in info["people"]]
