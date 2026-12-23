def recover(oracle) -> bytes:
    info = oracle.info(None)
    files = info["dictionary"]
    budget = info["budget"]
    # Equal files give equal ciphertexts,
    # so "match" means: this is the file.
    for candidate in files[:budget]:
        reply = oracle.test(candidate)
        if reply["status"] == "match":
            return candidate
    # Every allowed test said "no-match".
    return b""
