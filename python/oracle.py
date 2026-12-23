"""The Dedup Vault Challenge game, in plain Python, for the take-home kit.

It follows the page game (src/challenge/dictionary-recovery.ts) rule by rule:
the same eight public files, the same budgets, the same checks in the same
order and the same texts (fixtures/messages.json). Only the encryption is not
repeated here. On the page, test(candidate) really encrypts your guess with
AES-128-CTR under the local key or the VOPRF key and compares it with the
stored ciphertext. The kit gives the same answer by comparing the files
themselves, because equal files give equal ciphertexts and different files
give different ones. The kit's test computes the local key with hashlib only
to show the formula; see tests/test_kit.py for the fixture that checks it.

You do not need to read this file to do the exercises. run_game.py keeps the
game in its own process; your program never sees this object.
"""

import hashlib
import json
import secrets
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURE = json.loads((HERE / "fixtures" / "dictionary-game.json").read_text(encoding="utf-8"))
MESSAGES = json.loads((HERE / "fixtures" / "messages.json").read_text(encoding="utf-8"))

EXERCISES = ("local-mle", "server-aided")
DICTIONARY = tuple(candidate.encode("utf-8") for candidate in FIXTURE["dictionary"])
PUBLIC_PARAMETER = bytes.fromhex(FIXTURE["publicParameterHex"])
FILE_BYTES = 32
LOCAL_BUDGET = len(DICTIONARY)          # 8 test calls in local mode
SERVER_BUDGET = FIXTURE["serverBudget"]  # 3 answered test calls in server-aided mode
SERVER_CALLS = SERVER_BUDGET + 1        # the 4th call is answered "rate-limited"
PUBLIC_LIMIT = 1                        # info(None) may be called once


class GameError(Exception):
    """A broken rule. The game ends as an error, never as a win or a loss."""


@dataclass(frozen=True)
class Outcome:
    won: bool
    title: str
    detail: str


def local_data_key(file_bytes):
    """first128(SHA-256(P || file)): the local message-locked key."""
    return hashlib.sha256(PUBLIC_PARAMETER + bytes(file_bytes)).digest()[:16]


class RecoveryGame:
    """One game: a fresh stored file, drawn with the secrets module."""

    def __init__(self, mode="local-mle", target_index=None):
        if mode not in EXERCISES:
            raise ValueError(f"mode must be one of {', '.join(EXERCISES)}")
        self._mode = mode
        self._target_index = secrets.randbelow(len(DICTIONARY)) if target_index is None else target_index
        if type(self._target_index) is not int or not 0 <= self._target_index < len(DICTIONARY):
            raise ValueError("invalid target index")
        self._target = DICTIONARY[self._target_index]
        self._budget = LOCAL_BUDGET if mode == "local-mle" else SERVER_BUDGET
        self._calls = SERVER_CALLS if mode == "server-aided" else LOCAL_BUDGET
        self._counted = 0
        self._uncounted = 0
        self._evaluated = 0
        self._ended = False

    # The two oracle methods, in the page's order of checks: an ended game,
    # then the call limit, then the argument.

    def info(self, argument):
        self._open()
        self._uncounted += 1
        if self._uncounted > PUBLIC_LIMIT:
            self._stop(MESSAGES["publicLimit"])
        if argument is not None:
            self._stop(MESSAGES["infoArgument"])
        return {
            "mode": self._mode,
            "dictionary": list(DICTIONARY),
            "budget": self._budget,
            "remaining": self._budget,
        }

    def test(self, candidate):
        self._open()
        self._counted += 1
        if self._counted > self._calls:
            self._stop(MESSAGES["overBudget"].format(budget=self._calls, call=self._counted))
        if type(candidate) is not bytes:
            self._stop(MESSAGES["testNotBytes"])
        if candidate not in DICTIONARY:
            self._stop(MESSAGES["testNotMember"])
        if self._mode == "server-aided" and self._evaluated >= SERVER_BUDGET:
            # The key server refuses before it evaluates anything.
            return {"status": "rate-limited", "remaining": 0}
        self._evaluated += 1
        return {
            "status": "match" if candidate == self._target else "no-match",
            "remaining": max(0, self._budget - self._evaluated),
        }

    def finish(self, answer):
        """Judge the returned value. A wrong type or length is an error, not a loss."""
        self._open()
        if type(answer) is not bytes:
            self._stop(MESSAGES["returnNotBytes"])
        if len(answer) not in (0, FILE_BYTES):
            self._stop(MESSAGES["returnLength"])
        self._ended = True
        if answer == self._target:
            return Outcome(True, MESSAGES["wonTitle"], MESSAGES["wonDetail"])
        if len(answer) == 0:
            detail = MESSAGES["emptyDetail"]
        elif answer in DICTIONARY:
            detail = MESSAGES["wrongDetail"]
        else:
            detail = MESSAGES["outsideDetail"]
        return Outcome(False, MESSAGES["lostTitle"], detail)

    def _open(self):
        if self._ended:
            raise GameError(MESSAGES["ended"])

    def _stop(self, message):
        self._ended = True
        raise GameError(message)


def create_game(mode="local-mle", target_index=None):
    """A fresh game. target_index is only for tests; leave it out to draw the file at random."""
    return RecoveryGame(mode, target_index)
