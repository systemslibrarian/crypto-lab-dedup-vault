import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from oracle import DICTIONARY, GameError, PUBLIC_PARAMETER, SERVER_BUDGET, create_game, local_data_key
from run_game import load_program


class KitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads((ROOT / "fixtures/dictionary-game.json").read_text(encoding="utf-8"))
        cls.solution = staticmethod(load_program(ROOT / "solutions/enumerate.py"))

    def test_standard_library_hash_reproduces_the_local_fixture(self):
        target = DICTIONARY[self.fixture["localTargetIndex"]]
        self.assertEqual(PUBLIC_PARAMETER.hex(), self.fixture["publicParameterHex"])
        self.assertEqual(local_data_key(target).hex(), self.fixture["localDataKeyHex"])
        self.assertEqual([candidate.decode("utf-8") for candidate in DICTIONARY], self.fixture["dictionary"])

    def test_solution_recovers_every_local_target(self):
        wins = 0
        for index in range(len(DICTIONARY)):
            game = create_game("local-mle", index)
            wins += int(game.finish(self.solution(game)()))
        self.assertEqual(wins, 8)

    def test_solution_recovers_exactly_three_server_targets(self):
        wins = 0
        for index in range(len(DICTIONARY)):
            game = create_game("server-aided", index)
            wins += int(game.finish(self.solution(game)()))
        self.assertEqual(wins, SERVER_BUDGET)

    def test_starter_returns_the_explicit_no_recovery_sentinel(self):
        starter = load_program(ROOT / "starters/recover.py")
        game = create_game("local-mle", 5)
        self.assertFalse(game.finish(starter(game)()))

    def test_limits_schema_and_sticky_errors_fail_closed(self):
        bad = create_game("local-mle", 0)
        with self.assertRaisesRegex(GameError, "public dictionary"):
            bad.test(b"x" * 32)
        with self.assertRaises(GameError):
            bad.finish(DICTIONARY[0])
        for answer in ([1, 2], bytearray(DICTIONARY[0]), b"x", b"x" * 31):
            fresh = create_game("local-mle", 0)
            with self.assertRaises(GameError):
                fresh.finish(answer)


if __name__ == "__main__":
    unittest.main()
