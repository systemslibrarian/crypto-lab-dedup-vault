# Dedup Vault Python kit

Write `def recover(oracle) -> bytes:`. Each trial uniformly samples one exact 32-byte target from the committed eight-file public dictionary.

- `oracle.info(None)` may be called once and returns copied dictionary bytes, the mode and the logical evaluation budget.
- `oracle.test(candidate)` accepts exact dictionary members only and returns `match`, `no-match`, or the server mode’s explicit `rate-limited` refusal.
- Return the matched candidate bytes. Return `b""` when the budget ends without recovery.
- A blind candidate succeeds with probability `1/8`. Complete local enumeration succeeds with probability one; the fixed-order server solution succeeds on exactly `3/8` uniformly selected targets.

Run both modes and the tests from this directory:

```bash
python3 run_game.py solutions/enumerate.py --mode local-mle --trials 20
python3 run_game.py solutions/enumerate.py --mode server-aided --trials 80
python3 -m unittest discover -s tests -v
```

The native oracle mirrors the browser game’s public dictionary, budgets, status replies, exact checker and fresh uniform target sampling using only the Python standard library. The browser remains authoritative for the existing AES and RFC 9497 VOPRF computations; their secret values never cross the challenge bridge. The fixture independently reproduces the local MLE key derivation with Python `hashlib` over a 32-byte input, while the lab’s existing JavaScript vector tests cover AES-CTR and VOPRF internals.
