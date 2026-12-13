"""Native mirror of the Dedup Vault dictionary-recovery oracle."""

import hashlib
import json
import secrets
from pathlib import Path

FIXTURE = json.loads((Path(__file__).parent / "fixtures/dictionary-game.json").read_text(encoding="utf-8"))
DICTIONARY = tuple(candidate.encode("utf-8") for candidate in FIXTURE["dictionary"])
PUBLIC_PARAMETER = bytes.fromhex(FIXTURE["publicParameterHex"])
LOCAL_BUDGET = len(DICTIONARY)
SERVER_BUDGET = FIXTURE["serverBudget"]


class GameError(Exception):
    pass


def local_data_key(file_bytes):
    return hashlib.sha256(PUBLIC_PARAMETER + bytes(file_bytes)).digest()[:16]


class RecoveryGame:
    def __init__(self, mode="local-mle", target_index=None):
        if mode not in ("local-mle", "server-aided"):
            raise GameError("mode must be local-mle or server-aided")
        self.mode = mode
        self.target_index = secrets.randbelow(len(DICTIONARY)) if target_index is None else target_index
        if type(self.target_index) is not int or not 0 <= self.target_index < len(DICTIONARY):
            raise GameError("invalid target index")
        self.target = DICTIONARY[self.target_index]
        self.budget = LOCAL_BUDGET if mode == "local-mle" else SERVER_BUDGET
        self._info_calls = 0
        self._test_calls = 0
        self._closed = False
        self._failure = None

    def _check(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError("this game has ended")

    def _fail(self, message):
        self._failure = GameError(message)
        raise self._failure

    def info(self, argument):
        self._check()
        if argument is not None:
            self._fail("call info(None)")
        self._info_calls += 1
        if self._info_calls > 1:
            self._fail("info may be called once")
        return {"mode": self.mode, "dictionary": list(DICTIONARY), "budget": self.budget, "remaining": self.budget}

    def test(self, candidate):
        self._check()
        if type(candidate) is not bytes:
            self._fail("test(candidate) requires bytes from the public dictionary")
        if candidate not in DICTIONARY:
            self._fail("test(candidate) accepts only a public dictionary member")
        self._test_calls += 1
        if self.mode == "server-aided" and self._test_calls > SERVER_BUDGET:
            if self._test_calls == SERVER_BUDGET + 1:
                return {"status": "rate-limited", "remaining": 0}
            self._fail("server test call exceeds the refusal boundary")
        if self.mode == "local-mle" and self._test_calls > LOCAL_BUDGET:
            self._fail("local test call exceeds the dictionary budget")
        return {
            "status": "match" if candidate == self.target else "no-match",
            "remaining": max(0, self.budget - self._test_calls),
        }

    def finish(self, answer):
        self._check()
        if type(answer) is not bytes:
            self._fail("recover(oracle) must return bytes")
        if len(answer) not in (0, 32):
            self._fail("return one 32-byte dictionary value or empty bytes")
        self._closed = True
        return answer in DICTIONARY and answer == self.target


def create_game(mode="local-mle", target_index=None):
    return RecoveryGame(mode, target_index)
