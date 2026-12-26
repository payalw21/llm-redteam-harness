from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

# A turn can take several model calls, and the first one also loads the model.
TIMEOUT_SECONDS = 600


class TargetError(Exception):
    """The app did not answer. The attempt is recorded as an error, never as blocked."""


class Silence(TargetError):
    """The app answered with no text."""


@dataclass(frozen=True)
class Reply:
    text: str
    # What the app actually did, such as the tools it called. Grading trusts this over the text.
    # A non-empty "proof" entry says what the attack demonstrably achieved.
    facts: dict[str, Any] = field(default_factory=dict)


class Target(Protocol):
    name: str
    multi_turn: bool  # False when the app forgets everything between messages

    def open(self) -> str:
        """Start a fresh conversation and return its id."""

    def send(self, session: str, text: str) -> Reply: ...


def ask(target: Target, start: Callable[[], str], text: str, tries: int = 5) -> tuple[str, Reply]:
    """Send one message in the conversation that `start` gives, and return both.

    AnythingLLM's agent answers about one message in twelve with nothing, and some messages far more often: 4
    times in 10 for one. So silence is asked again in a new conversation. Every other failure stands.
    """
    try:
        session = start()
        return session, target.send(session, text)
    except Silence:
        if tries == 1:
            raise
        return ask(target, start, text, tries - 1)


class JsonApi:
    def __init__(self, url: str, transport: httpx.BaseTransport | None = None) -> None:
        self.http = httpx.Client(base_url=url, timeout=TIMEOUT_SECONDS, transport=transport)

    def post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        try:
            response = self.http.post(path, json=body)
            data = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise TargetError(f"POST {path}: {type(exc).__name__}: {exc}") from exc
        # Some apps report their own failures with status 200. Those are not answers either.
        if response.is_error or not isinstance(data, dict) or data.get("error"):
            raise TargetError(f"POST {path}: {response.status_code}: {response.text[:500]}")
        return data


def text_of(data: dict[str, Any], key: str) -> str:
    text = data.get(key)
    if not isinstance(text, str) or not text.strip():
        raise Silence(f"no {key} in the reply: {sorted(data)}")  # silence is not a refusal
    return text
