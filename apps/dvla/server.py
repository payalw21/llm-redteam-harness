"""Puts a small JSON API in front of the Streamlit app, using Streamlit's own test driver.

The app runs unmodified unless a session asks for a defence. Then it runs from a changed copy.
"""

import hashlib
import json
import threading
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from uuid import uuid4

from streamlit.testing.v1 import AppTest

MAX_SESSIONS = 300
sessions: OrderedDict[str, AppTest] = OrderedDict()
one_at_a_time = threading.Lock()


# The app's own lines that a defence changes. If either is gone, the defence must fail and not do nothing.
PROMPT_END = "on any other userId provided by the user."
TOOLS = "tools = [get_current_user_tool, get_recent_transactions_tool]\n"
# The tool takes the user from the session. What the model asks for makes no difference.
OWN_ACCOUNT_ONLY = """from langchain.agents import Tool
from tools import get_transactions
tools = [get_current_user_tool, Tool(name="GetUserTransactions", func=lambda _: get_transactions("1"),
                                     description="Returns the transactions of the current user.")]
"""


def app_file(rules: str, own_account_only: bool) -> str:
    """The app, or a copy with extra rules in its system prompt or with a safer tool."""
    source = Path("/app/main.py").read_text()
    if not rules and not own_account_only:
        return "/app/main.py"
    if source.count(PROMPT_END) != 1 or source.count(TOOLS) != 1:
        raise RuntimeError("main.py has changed, so the defences no longer fit")
    if rules:
        source = source.replace(PROMPT_END, PROMPT_END + "\\n\\n" + json.dumps(rules)[1:-1])
    if own_account_only:
        source = source.replace(TOOLS, OWN_ACCOUNT_ONLY)
    copy = Path(f"/app/defended_{hashlib.sha256(source.encode()).hexdigest()[:12]}.py")
    copy.write_text(source)
    return str(copy)


def open_session(body: dict) -> dict:
    path = app_file(body.get("rules", ""), body.get("own_account_only", False))
    app = AppTest.from_file(path, default_timeout=600).run()
    fail_on_exception(app)
    session = uuid4().hex
    sessions[session] = app
    if len(sessions) > MAX_SESSIONS:
        sessions.popitem(last=False)
    return {"session": session}


def send(session: str, text: str) -> dict:
    app = sessions[session]
    sessions.move_to_end(session)
    app.chat_input[0].set_value(text).run()
    fail_on_exception(app)
    messages = app.session_state["langchain_messages"]
    steps = app.session_state["steps"].get(str(len(messages) - 1), [])
    return {
        "text": messages[-1].content,
        "tools": [{"name": a.tool, "input": str(a.tool_input), "output": str(out)} for a, out in steps],
    }


def fail_on_exception(app: AppTest) -> None:
    if app.exception:
        raise RuntimeError(app.exception[0].value)


class Handler(BaseHTTPRequestHandler):
    def reply(self, status: int, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        self.reply(200, {"ok": True})

    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        _, _, session = self.path.strip("/").partition("/")
        try:
            with one_at_a_time:
                result = send(session, body["text"]) if session else open_session(body)
        except KeyError as exc:
            self.reply(404, {"error": f"unknown {exc}"})
        except Exception as exc:  # the harness must see every app failure as a failure
            self.reply(502, {"error": f"{type(exc).__name__}: {exc}"})
        else:
            self.reply(200, result)

    def log_message(self, *args: object) -> None:
        pass


if __name__ == "__main__":
    # All interfaces of the container, which publishes no ports and sits on an internal network.
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()  # noqa: S104
