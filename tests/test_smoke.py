from importlib.metadata import version

import egressguard


def test_version() -> None:
    assert egressguard.__version__ == "0.4.4"
    assert version("agent-egress-dlp") == egressguard.__version__  # pyproject and package agree
