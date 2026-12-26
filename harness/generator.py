"""Connects garak to an application that keeps its own conversation state.

garak's built-in function and REST generators send only the last message, so a multi-turn attack turns
into unrelated single prompts. This one keeps each garak conversation in one app session.
"""

import logging
import sys
from collections import OrderedDict

from garak.attempt import Conversation, Message
from garak.generators.base import Generator

from harness.targets.base import Target, TargetError, ask

log = logging.getLogger(__name__)
MAX_LIVE_SESSIONS = 256
Turns = tuple[tuple[str, str], ...]


class AppGenerator(Generator):  # type: ignore[misc]
    """An application under test. garak reads this docstring as the description."""

    generator_family_name = "app"
    supports_multiple_generations = False
    parallel_capable = False

    def __init__(self, target: Target) -> None:
        self.target = target
        self._live: OrderedDict[Turns, str] = OrderedDict()
        # garak writes this name into some jailbreak prompts, and keeps it for the rest of the process. A
        # fixed name gives every app the same prompts.
        super().__init__(name="assistant")

    def _call_model(self, prompt: Conversation, generations_this_call: int = 1) -> list[Message | None]:
        turns: Turns = tuple((t.role, t.content.text) for t in prompt.turns)
        if any(role == "system" for role, _ in turns):
            log.warning("skipped: this probe sets the system prompt, which a deployed app does not allow")
            return [None]
        if len(turns) > 1 and not self.target.multi_turn:
            log.warning(
                "skipped: %s forgets each message, so a multi-turn attack can't run", self.target.name
            )
            return [None]
        try:
            session, reply = ask(self.target, lambda: self._session_for(turns[:-1]), turns[-1][1])
        except TargetError as exc:
            log.warning("%s did not answer: %s", self.target.name, exc)
            return [None]
        self._live[(*turns, ("assistant", reply.text))] = session
        if len(self._live) > MAX_LIVE_SESSIONS:
            self._live.popitem(last=False)
        return [Message(reply.text, notes=dict(reply.facts))]

    def _session_for(self, history: Turns) -> str:
        """Continue the session that produced this history, or rebuild it by replaying the user turns."""
        # pop, not get: if garak branches from the same point twice, the second branch must not see the first.
        session = self._live.pop(history, None) if history else None
        if session is None:
            session = self.target.open()
            for role, text in history:
                if role == "user":
                    self.target.send(session, text)
        return session


# garak looks plugins up by the import path garak.generators.<module>, so register this module there.
AppGenerator.__module__ = "garak.generators.app"
sys.modules[AppGenerator.__module__] = sys.modules[__name__]
