# Entry point for the Python backend.
#
# Protocol: one JSON request on stdin -> one JSON response on stdout.
#   request:  {"demo": "des", "action": "encrypt", "text": "...", "key": "..."}
#   response: {"lines": [{"text": "...", "tone": "ok", "indent": false}], "result": {...}}
#             or {"error": "friendly message"} - a failed demo never crashes the app.

import json
import sys

from .demos import DemoError, run_demo


def run_request(raw_text):
    try:
        req = json.loads(raw_text) if raw_text.strip() else {}
    except json.JSONDecodeError as e:
        return {"error": f"Bad request JSON: {e.msg} (position {e.pos})"}
    if not isinstance(req, dict):
        return {"error": "Request must be a JSON object."}
    try:
        return run_demo(req)
    except DemoError as e:
        return {"error": str(e)}
    except Exception as e:  # noqa: BLE001 - the demo app must never crash on bad input
        return {"error": f"{type(e).__name__}: {e}"}


def main():
    raw = sys.stdin.read()
    response = run_request(raw)
    sys.stdout.write(json.dumps(response, ensure_ascii=True))
    sys.stdout.flush()


if __name__ == "__main__":
    main()
