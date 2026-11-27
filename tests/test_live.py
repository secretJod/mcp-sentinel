import sys
from pathlib import Path

import pytest

from mcp_sentinel.live import fetch_stdio

SERVER = Path(__file__).with_name("fake_mcp_server.py")


def test_fetch_stdio_follows_pagination_and_skips_log_lines():
    tools = fetch_stdio(f"{sys.executable} {SERVER}", server="fake")
    assert [t.name for t in tools] == ["p1", "p2"]
    assert all(t.server == "fake" for t in tools)


def test_fetch_stdio_times_out_on_silent_server():
    with pytest.raises(RuntimeError, match="timed out"):
        fetch_stdio(f"{sys.executable} -c 'import time; time.sleep(30)'", timeout=1)
