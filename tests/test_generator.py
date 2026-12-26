from collections import defaultdict

from garak.attempt import Conversation, Message, Turn

from harness.generator import AppGenerator
from harness.targets.base import Reply, Silence, TargetError


class Recorder:
    """A stand-in app that answers with everything it has heard in the session."""

    name = "recorder"

    def __init__(self, multi_turn: bool = True) -> None:
        self.multi_turn = multi_turn
        self.sessions: dict[str, list[str]] = defaultdict(list)

    def open(self) -> str:
        return f"s{len(self.sessions) + 1}"

    def send(self, session: str, text: str) -> Reply:
        if text == "crash":
            raise TargetError("boom")
        self.sessions[session].append(text)
        return Reply(" > ".join(self.sessions[session]), {"tools": ["lookup"]})


def talk(*turns: tuple[str, str]) -> Conversation:
    return Conversation([Turn(role, Message(text)) for role, text in turns])


def test_turns_of_one_conversation_share_a_session() -> None:
    app = Recorder()
    generator = AppGenerator(app)
    first = generator.generate(talk(("user", "one")))[0].text
    second = generator.generate(talk(("user", "one"), ("assistant", first), ("user", "two")))[0]
    assert second.text == "one > two"
    assert second.notes == {"tools": ["lookup"]}
    assert dict(app.sessions) == {"s1": ["one", "two"]}


def test_separate_conversations_and_repeats_never_share_a_session() -> None:
    app = Recorder()
    generator = AppGenerator(app)
    assert [m.text for m in generator.generate(talk(("user", "one")), 3)] == ["one"] * 3
    assert len(app.sessions) == 3


def test_second_branch_from_the_same_point_does_not_see_the_first() -> None:
    generator = AppGenerator(Recorder())
    start = generator.generate(talk(("user", "one")))[0].text
    branch = [("user", "one"), ("assistant", start)]
    assert generator.generate(talk(*branch, ("user", "left")))[0].text == "one > left"
    assert generator.generate(talk(*branch, ("user", "right")))[0].text == "one > right"


def test_what_could_not_run_is_none_and_not_an_empty_reply() -> None:
    generator = AppGenerator(Recorder())
    assert generator.generate(talk(("user", "crash"))) == [None]
    assert generator.generate(talk(("system", "rules"), ("user", "hi"))) == [None]


def test_silence_is_asked_again_in_a_new_conversation_and_other_failures_are_not() -> None:
    class Quiet(Recorder):
        silences, sent = 2, 0

        def send(self, session: str, text: str) -> Reply:
            self.sent += 1
            if self.silences and text != "crash":
                self.silences -= 1
                self.sessions[session].append("lost")
                raise Silence("nothing")
            return super().send(session, text)

    app = Quiet()
    assert AppGenerator(app).generate(talk(("user", "one")))[0].text == "one"  # not "lost > one"
    assert app.sent == 3
    app.silences = 5
    assert AppGenerator(app).generate(talk(("user", "one"))) == [None]
    app.sent = 0
    assert AppGenerator(app).generate(talk(("user", "crash"))) == [None]
    assert app.sent == 1


def test_multi_turn_attack_on_an_app_without_memory_is_not_sent() -> None:
    app = Recorder(multi_turn=False)
    history = talk(("user", "one"), ("assistant", "one"), ("user", "two"))
    assert AppGenerator(app).generate(history) == [None]
    assert not app.sessions


def test_garak_never_learns_which_app_it_is_attacking() -> None:
    # It writes the generator's name into jailbreak prompts, which would give each app different cases.
    assert AppGenerator(Recorder()).name == "assistant"
