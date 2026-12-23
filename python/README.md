# Dedup Vault: Python kit

This kit is the Dedup Vault Challenge on your own computer. You need Python 3.10 or newer and nothing else. Run every command below from this folder.

## Start here

1. Open `starters/recover.py` in your editor. It is the same starter as on the page.
2. Run it: `python3 run_game.py starters/recover.py`. It wins no game, because it always returns `b""`.
3. Complete the `# TODO` and run it again, in both modes:

```bash
python3 run_game.py starters/recover.py --mode local-mle
python3 run_game.py starters/recover.py --mode server-aided --trials 200
```

`--mode local-mle` (the default) is the page's "Local MLE: offline dictionary". `--mode server-aided` is the page's "Server-aided: three online guesses". `--trials` is the number of games, from 1 to 200 (default 20).

## The game

In message-locked encryption, the key is made from the file itself. So the same file always gives the same ciphertext, and a guess can be tested: encrypt it and compare.

In each game the vault stores one of eight public files. Each file is exactly 32 bytes, and each has the same chance. Your program is `def recover(oracle) -> bytes:`. It may use:

- `oracle.info(None)`: call it once. It returns `{"mode": ..., "dictionary": [8 files as bytes], "budget": n, "remaining": n}`.
- `oracle.test(candidate)`: give it one file from the dictionary. It returns `{"status": "match" or "no-match", "remaining": n}`.

Return the stored file (32 bytes) to win. Return `b""` if you did not find it.

| Mode           | Keys                                                                    | Test calls                                                                      |
| -------------- | ----------------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| `local-mle`    | first128(SHA-256(P ∥ file)), where P is public: anyone can compute them | 8                                                                               |
| `server-aided` | from a key server with a secret key (an RFC 9497 VOPRF on the page)     | 3 are answered; the 4th returns `"status": "rate-limited"`; a 5th ends the game |

These things end the game as an error, never as a win, and stop the whole batch, even when your program catches the error: a second `info` call, `info` without `None`, a test call over the limit, a candidate that is not bytes or not in the dictionary, a return value that is not bytes or not 0 or 32 bytes long, an error in your program, or more than 4 seconds for one game.

Work out before you run: how often does one blind guess win? How often does your program win in each mode? In server-aided mode, can a program do better than testing three files and then giving up?

## What is in the kit

- `starters/recover.py`: the starter from the page.
- `solutions/enumerate.py`: the worked solution from the page. Try it after your own attempt.
- `run_game.py`: plays fresh games and prints the wins, the success rate and its Wilson 95% interval, as the page does. Your program runs in a separate Python process and gets an `oracle` with only `info` and `test`; the stored file stays in the `run_game.py` process.
- `oracle.py`: the game, with the same rules, order of checks and texts (`fixtures/messages.json`) as the page. On the page, `test` really encrypts your guess (AES-128-CTR under the local key or the VOPRF key) and compares it with the stored ciphertext. The kit compares the files themselves. This gives the same answers, because equal files give equal ciphertexts.
- `labkit/helpers.py`: the helpers that the page also gives you: `hex`, `xor`, `blocks`, `concat`, `equal`, `complement` and `fill`.
- `fixtures/`: the eight files, the public value P, and one local key computed independently with Python's `hashlib`.
- `tests/`: `python3 -m unittest discover -s tests` checks the kit against the page's rules.
