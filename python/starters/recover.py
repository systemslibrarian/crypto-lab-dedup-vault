def recover(oracle) -> bytes:
    info = oracle.info(None)
    dictionary = info["dictionary"]
    budget = info["budget"]
    # TODO: test candidates from the public dictionary within the budget.
    _ = (dictionary, budget)
    return b""
