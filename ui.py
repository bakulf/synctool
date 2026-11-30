"""Minimal colored terminal output (ANSI), no dependencies.

Colors are used only when the stream is a terminal and NO_COLOR is not set
(https://no-color.org). FORCE_COLOR=1 enables them anyway.
"""

import os
import sys


def _enabled(stream):
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return hasattr(stream, "isatty") and stream.isatty() and os.environ.get("TERM") != "dumb"


def _style(code, text, stream):
    return "\033[%sm%s\033[0m" % (code, text) if _enabled(stream) else str(text)


def bold(text, stream=sys.stdout):
    return _style("1", text, stream)


def dim(text, stream=sys.stdout):
    return _style("2", text, stream)


def cyan(text, stream=sys.stdout):
    return _style("36", text, stream)


def _emit(code, mark, msg):
    print(_style(code, mark, sys.stderr), msg, file=sys.stderr)


def info(msg):
    """Progress / status message."""
    _emit("36", "»", msg)


def ok(msg):
    _emit("32", "✓", msg)


def warn(msg):
    _emit("33", "!", msg)


def error(msg):
    _emit("31", "✗", msg)


def hint(msg):
    print(_style("2", "  " + msg, sys.stderr), file=sys.stderr)


def fatal(msg, *hints):
    error(msg)
    for h in hints:
        hint(h)
    raise SystemExit(1)
