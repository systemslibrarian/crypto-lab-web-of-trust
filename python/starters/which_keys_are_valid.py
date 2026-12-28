def predict(scenario) -> list[bool]:
    info = scenario.info()
    print("owner trust:", info["owner_trust"])
    print("marginal signatures needed:", info["marginals_needed"], "- depth limit:", info["max_depth"])

    answers = []
    for person in info["people"]:
        signers = [one["signer"] for one in info["certifications"] if one["subject"] == person]
        print(person, "has signatures in the name of", signers)
        # TODO: decide whether the key of this person is valid for you.
        # Which of these signatures count, and are they enough?
        answers.append(False)

    # One answer for each person, in this order: True if the key is valid.
    # For now this says that no key is valid.
    return answers
