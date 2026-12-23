"""Tests of the take-home kit: the same game, rules, refusals and results as the page.

Run them from the kit folder with:  python -m unittest discover -s tests
"""

import collections
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import oracle as lab  # noqa: E402
import run_game  # noqa: E402
from oracle import DICTIONARY, GameError, RecoveryGame, create_game  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "dictionary-game.json").read_text(encoding="utf-8"))
MESSAGES = json.loads((ROOT / "fixtures" / "messages.json").read_text(encoding="utf-8"))
SOLUTION = (ROOT / "solutions" / "enumerate.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "recover.py").read_text(encoding="utf-8")


def program(body):
    return "def recover(oracle) -> bytes:\n" + "".join(f"    {line}\n" for line in body.splitlines())


def play(source, game, time_limit=run_game.TIME_LIMIT):
    with run_game.Runner(source, time_limit) as runner:
        return runner.play(game)


def stopped(source, game, time_limit=run_game.TIME_LIMIT):
    try:
        play(source, game, time_limit)
    except run_game.GameStopped as stop:
        return str(stop)
    raise AssertionError("the game should have stopped")


def refused(call):
    try:
        call()
    except GameError as error:
        return str(error)
    raise AssertionError("the call should have been refused")


def wins(source, mode):
    """Wins over the eight possible stored files, one game each, in one batch."""
    with run_game.Runner(source) as runner:
        return sum(runner.play(create_game(mode, index)).won for index in range(len(DICTIONARY)))


BLIND = program('return oracle.info(None)["dictionary"][0]')
GUESS_AFTER_THREE = program(
    'files = oracle.info(None)["dictionary"]\n'
    "for candidate in files[:3]:\n"
    '    if oracle.test(candidate)["status"] == "match":\n'
    "        return candidate\n"
    "return files[3]"
)


class GameRules(unittest.TestCase):
    def test_constants_match_the_page(self):
        self.assertEqual(lab.EXERCISES, ("local-mle", "server-aided"))
        self.assertEqual((lab.LOCAL_BUDGET, lab.SERVER_BUDGET, lab.SERVER_CALLS, lab.PUBLIC_LIMIT), (8, 3, 4, 1))
        self.assertEqual(len(set(DICTIONARY)), 8)
        self.assertTrue(all(type(item) is bytes and len(item) == 32 for item in DICTIONARY))
        self.assertEqual(run_game.TIME_LIMIT, 4.0)
        self.assertEqual(run_game.MAX_TRIALS, 200)

    def test_fixture_is_reproduced_with_hashlib(self):
        self.assertEqual([item.decode("utf-8") for item in DICTIONARY], FIXTURE["dictionary"])
        self.assertEqual(lab.PUBLIC_PARAMETER, b"Dedup Vault v1\x00\x01")
        target = DICTIONARY[FIXTURE["localTargetIndex"]]
        expected = hashlib.sha256(bytes.fromhex(FIXTURE["publicParameterHex"]) + target).hexdigest()[:32]
        self.assertEqual(expected, FIXTURE["localDataKeyHex"])
        self.assertEqual(lab.local_data_key(target).hex(), FIXTURE["localDataKeyHex"])
        game = create_game("local-mle", FIXTURE["localTargetIndex"])
        game.info(None)
        self.assertEqual([game.test(item)["status"] for item in DICTIONARY], FIXTURE["localStatuses"])

    def test_info_discloses_only_public_values(self):
        for mode, budget in (("local-mle", 8), ("server-aided", 3)):
            info = create_game(mode, 4).info(None)
            self.assertEqual(info, {"mode": mode, "dictionary": list(DICTIONARY), "budget": budget, "remaining": budget})

    def test_info_once_and_only_with_none(self):
        twice = create_game("local-mle", 0)
        twice.info(None)
        self.assertEqual(refused(lambda: twice.info(None)), MESSAGES["publicLimit"])
        self.assertEqual(refused(lambda: twice.test(DICTIONARY[0])), MESSAGES["ended"])
        for argument in ([], "None", 0, b""):
            game = create_game("local-mle", 0)
            self.assertEqual(refused(lambda: game.info(argument)), MESSAGES["infoArgument"], argument)

    def test_local_mode_answers_eight_tests_then_refuses(self):
        game = create_game("local-mle", 5)
        replies = [game.test(item) for item in DICTIONARY]
        self.assertEqual([reply["status"] for reply in replies], FIXTURE["localStatuses"])
        self.assertEqual([reply["remaining"] for reply in replies], [7, 6, 5, 4, 3, 2, 1, 0])
        self.assertEqual(refused(lambda: game.test(DICTIONARY[5])), MESSAGES["overBudget"].format(budget=8, call=9))
        self.assertEqual(
            MESSAGES["overBudget"].format(budget=8, call=9),
            "Over budget: this game allows 8 oracle calls, and your program made call number 9 (oracle.test). The game ends as an error, never a win.",
        )

    def test_server_mode_answers_three_then_rate_limited_then_refuses(self):
        game = create_game("server-aided", 7)
        self.assertEqual([game.test(item) for item in DICTIONARY[:3]], [
            {"status": "no-match", "remaining": 2},
            {"status": "no-match", "remaining": 1},
            {"status": "no-match", "remaining": 0},
        ])
        self.assertEqual(game.test(DICTIONARY[7]), {"status": "rate-limited", "remaining": 0})
        self.assertEqual(refused(lambda: game.test(DICTIONARY[7])), MESSAGES["overBudget"].format(budget=4, call=5))
        early = create_game("server-aided", 1)
        self.assertEqual(early.test(DICTIONARY[1]), {"status": "match", "remaining": 2})

    def test_argument_rules_in_the_page_order(self):
        for argument in ("text", list(DICTIONARY[0]), bytearray(DICTIONARY[0]), True, None, [DICTIONARY[0]]):
            game = create_game("local-mle", 0)
            self.assertEqual(refused(lambda: game.test(argument)), MESSAGES["testNotBytes"], argument)
        for argument in (b"x" * 32, DICTIONARY[0][:31], DICTIONARY[0] + b" ", b""):
            game = create_game("server-aided", 0)
            self.assertEqual(refused(lambda: game.test(argument)), MESSAGES["testNotMember"], argument)
        late = create_game("local-mle", 0)
        for item in DICTIONARY:
            late.test(item)
        self.assertEqual(refused(lambda: late.test("text")), MESSAGES["overBudget"].format(budget=8, call=9))
        refused_server = create_game("server-aided", 0)
        for item in DICTIONARY[:3]:
            refused_server.test(item)
        self.assertEqual(refused(lambda: refused_server.test(b"x" * 32)), MESSAGES["testNotMember"])

    def test_answers(self):
        target = DICTIONARY[2]
        cases = [
            (target, True, "wonTitle", "wonDetail"),
            (b"", False, "lostTitle", "emptyDetail"),
            (DICTIONARY[3], False, "lostTitle", "wrongDetail"),
            (b"y" * 32, False, "lostTitle", "outsideDetail"),
        ]
        for answer, won, title, detail in cases:
            outcome = create_game("local-mle", 2).finish(answer)
            self.assertEqual((outcome.won, outcome.title, outcome.detail), (won, MESSAGES[title], MESSAGES[detail]))
        for answer in ("text", [target], bytearray(target), 1, None, True, (target,)):
            self.assertEqual(refused(lambda: create_game("local-mle", 2).finish(answer)), MESSAGES["returnNotBytes"], answer)
        for answer in (b"x", target[:31], target + b" "):
            self.assertEqual(refused(lambda: create_game("local-mle", 2).finish(answer)), MESSAGES["returnLength"], answer)
        done = create_game("local-mle", 2)
        done.finish(target)
        self.assertEqual(refused(lambda: done.finish(target)), MESSAGES["ended"])
        self.assertEqual(refused(lambda: done.test(target)), MESSAGES["ended"])

    def test_fresh_uniform_target_in_every_game(self):
        counts = collections.Counter(create_game("local-mle")._target_index for _ in range(800))
        self.assertEqual(set(counts), set(range(8)))
        self.assertTrue(all(60 <= count <= 140 for count in counts.values()), counts)
        with self.assertRaises(ValueError):
            create_game("local", 0)
        with self.assertRaises(ValueError):
            create_game("local-mle", 8)


class ProgramRuns(unittest.TestCase):
    def test_solution_starter_and_baselines(self):
        self.assertEqual(wins(SOLUTION, "local-mle"), 8)
        self.assertEqual(wins(SOLUTION, "server-aided"), 3)
        self.assertIn("# TODO", STARTER)
        self.assertNotIn("oracle.test(", STARTER.replace("# oracle.test(candidate).", ""))
        self.assertEqual(wins(STARTER, "local-mle"), 0)
        self.assertEqual(wins(STARTER, "server-aided"), 0)
        self.assertEqual(wins(BLIND, "local-mle"), 1)
        self.assertEqual(wins(BLIND, "server-aided"), 1)
        self.assertEqual(wins(GUESS_AFTER_THREE, "server-aided"), 4)

    def test_the_program_gets_only_info_and_test(self):
        for body, message in [
            ("return oracle._target", "The oracle has no method '_target'. This game offers: info, test."),
            ("return oracle.finish(b'')", "The oracle has no method 'finish'. This game offers: info, test."),
            ("oracle._evaluated = 0\nreturn b''", "The oracle is read-only."),
        ]:
            self.assertTrue(stopped(program(body), create_game("server-aided", 0)).endswith(message))

    def test_the_game_is_not_in_the_program_process(self):
        search = (
            "import gc, sys\n"
            "def game_like(value):\n"
            "    if type(value).__name__ == 'RecoveryGame':\n"
            "        return True\n"
            "    return isinstance(value, dict) and isinstance(value.get('_target'), bytes) and isinstance(value.get('_target_index'), int)\n"
            "def recover(oracle) -> bytes:\n"
            "    for value in gc.get_objects():\n"
            "        if game_like(value):\n"
            "            return value['_target'] if isinstance(value, dict) else value._target\n"
            "    frame = sys._getframe()\n"
            "    while frame is not None:\n"
            "        for value in frame.f_locals.values():\n"
            "            if game_like(value) or game_like(getattr(value, '__dict__', None)):\n"
            "                return value._target\n"
            "        frame = frame.f_back\n"
            "    return b''\n"
        )
        with run_game.Runner(search) as runner:
            for index in range(8):
                outcome = runner.play(create_game("server-aided", index))
                self.assertEqual(outcome.detail, MESSAGES["emptyDetail"])
        # The same search does find a game that lives in its own process.
        namespace = {}
        exec(compile(search, "<search>", "exec"), namespace)
        here = RecoveryGame("local-mle", 6)
        self.assertIn(namespace["recover"](None), DICTIONARY)
        del here

    def test_page_conversions(self):
        found = (
            "for candidate in oracle.info(None)['dictionary']:\n"
            "    if oracle.test({wrap}(candidate))['status'] == 'match':\n"
            "        return {wrap}(candidate)\n"
            "return b''"
        )
        for wrap in ("bytearray", "memoryview", "bytes"):
            self.assertTrue(play(program(found.format(wrap=wrap)), create_game("local-mle", 6)).won, wrap)
        self.assertEqual(stopped(program("oracle.info(None)\noracle.test(tuple(b'abc'))"), create_game("local-mle", 0)), MESSAGES["testNotBytes"])
        self.assertEqual(stopped(program("return (b'', b'')"), create_game("local-mle", 0)), MESSAGES["returnNotBytes"])
        self.assertEqual(stopped(program("return True"), create_game("local-mle", 0)), MESSAGES["returnNotBytes"])

    def test_refusals_end_the_game_even_when_caught(self):
        cases = [
            ("try:\n    oracle.test(b'x' * 32)\nexcept Exception:\n    pass\n", MESSAGES["testNotMember"]),
            ("try:\n    oracle.info()\nexcept Exception:\n    pass\n", MESSAGES["infoArgument"]),
            ("oracle.info(None)\ntry:\n    oracle.info(None)\nexcept Exception:\n    pass\n", MESSAGES["publicLimit"]),
            ("for c in DICT * 2:\n    try:\n        oracle.test(c)\n    except Exception:\n        pass\n", MESSAGES["overBudget"].format(budget=8, call=9)),
            ("oracle.test(DICT[0], DICT[1])\n", MESSAGES["testNotBytes"]),
            ("try:\n    oracle.test([2 ** 60])\nexcept Exception:\n    pass\n", "is too large to send"),
        ]
        prefix = "DICT = " + repr(list(DICTIONARY)) + "\n"
        for body, message in cases:
            source = prefix + program(body + "return DICT[3]")
            self.assertIn(message, stopped(source, create_game("local-mle", 3)), body)
        for body, message in [
            ("pass", "finished without returning anything"),
            ("return 'text'", MESSAGES["returnNotBytes"]),
            ("return b'x'", MESSAGES["returnLength"]),
            ("raise ValueError('student test failure')", "Line 2: ValueError: student test failure"),
            ("raise SystemExit(0)", "SystemExit"),
        ]:
            self.assertIn(message, stopped(program(body), create_game("local-mle", 0)), body)

    def test_async_programs_must_await(self):
        awaited = (
            "async def recover(oracle) -> bytes:\n"
            "    info = await oracle.info(None)\n"
            "    for candidate in info['dictionary']:\n"
            "        if (await oracle.test(candidate))['status'] == 'match':\n"
            "            return candidate\n"
        )
        self.assertTrue(play(awaited, create_game("local-mle", 4)).won)
        forgot = "async def recover(oracle) -> bytes:\n    oracle.info(None)\n    return b''\n"
        self.assertIn("Await every oracle call", stopped(forgot, create_game("local-mle", 4)))

    def test_time_limit(self):
        self.assertIn("took longer than 0.5 seconds", stopped(program("while True:\n    pass"), create_game(), time_limit=0.5))

    def test_summary(self):
        outcomes = [create_game("local-mle", 0).finish(answer) for answer in (DICTIONARY[0], DICTIONARY[0], b"", DICTIONARY[1])]
        lines = run_game.summary("local-mle", outcomes)
        self.assertEqual(lines[0], "local-mle: 2/4 wins, success rate 50.00%")
        self.assertEqual(lines[1], "Wilson 95% interval for the success rate: 15.00% to 85.00%")

    def test_run_game_as_a_command(self):
        def command(*arguments):
            return subprocess.run(
                [sys.executable, str(ROOT / "run_game.py"), *arguments],
                capture_output=True, text=True, cwd=tempfile.gettempdir(), timeout=120,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            )

        solution = str(ROOT / "solutions" / "enumerate.py")
        local = command(solution, "--trials", "12")
        self.assertEqual(local.returncode, 0, local.stderr)
        self.assertIn("local-mle: 12/12 wins, success rate 100.00%", local.stdout)
        self.assertEqual(local.stdout.count("WIN "), 12)
        server = command(solution, "--mode", "server-aided", "--trials", "200")
        self.assertEqual(server.returncode, 0, server.stderr)
        self.assertRegex(server.stdout, r"server-aided: \d+/200 wins")
        starter = command(str(ROOT / "starters" / "recover.py"), "--mode", "server-aided", "--trials", "5")
        self.assertIn("server-aided: 0/5 wins, success rate 0.00%", starter.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text(program("return oracle._target"), encoding="utf-8")
            refused_run = command(str(cheat), "--trials", "3")
        self.assertEqual(refused_run.returncode, 1)
        self.assertIn("game 1 stopped: Line 2: AttributeError: The oracle has no method '_target'", refused_run.stdout)
        self.assertIn("never counted as a loss", refused_run.stdout)
        self.assertNotEqual(command(solution, "--trials", "0").returncode, 0)
        self.assertNotEqual(command(solution, "--trials", "201").returncode, 0)
        self.assertNotEqual(command(solution, "--mode", "local").returncode, 0)


if __name__ == "__main__":
    unittest.main()
