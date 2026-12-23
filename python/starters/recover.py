def recover(oracle) -> bytes:
    info = oracle.info(None)
    # 8 public files, 32 bytes each
    dictionary = info["dictionary"]
    # how many test calls you may make
    budget = info["budget"]
    # TODO: find the stored file with
    # oracle.test(candidate).
    return b""  # b"" means: not found
