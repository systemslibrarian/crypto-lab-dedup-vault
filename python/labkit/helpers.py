"""Small byte helpers kept in scope for every Crypto Lab starter."""


def hex(value):
    return bytes(value).hex()


def xor(left, right):
    left, right = bytes(left), bytes(right)
    if len(left) != len(right):
        raise ValueError("xor inputs must have equal length")
    return bytes(a ^ b for a, b in zip(left, right))


def blocks(value, width):
    value = bytes(value)
    if not isinstance(width, int) or width <= 0:
        raise ValueError("block width must be a positive integer")
    return [value[index:index + width] for index in range(0, len(value), width)]


def concat(*values):
    return b"".join(bytes(value) for value in values)


def equal(left, right):
    return bytes(left) == bytes(right)


def complement(value):
    return bytes(byte ^ 0xFF for byte in bytes(value))


__all__ = ["hex", "xor", "blocks", "concat", "equal", "complement"]
