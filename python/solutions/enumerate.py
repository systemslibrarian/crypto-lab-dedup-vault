def recover(oracle) -> bytes:
    info = oracle.info(None)
    for candidate in info["dictionary"][:info["budget"]]:
        result = oracle.test(candidate)
        if result["status"] == "match":
            return candidate
        if result["status"] == "rate-limited":
            break
    return b""
