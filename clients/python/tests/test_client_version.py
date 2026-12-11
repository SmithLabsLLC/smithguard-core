"""Client release metadata and public request labels stay in agreement."""

import importlib.metadata
from pathlib import Path

import httpx
import pytest

import smithguard_client
from smithguard_client import run
from smithguard_client.discovery import artifact
from smithguard_client.transport import PublicReader, ReadFailure


def test_version_strings_agree():
    version = smithguard_client.__version__
    assert version == run.TOOL_VERSION
    assert importlib.metadata.version("smithguard-client") == version
    seen = []

    def handler(request):
        seen.append(request.headers["User-Agent"])
        return httpx.Response(429)

    with pytest.raises(ReadFailure):
        PublicReader(_transport=httpx.MockTransport(handler)).assess(artifact("public", "1"))
    assert seen == ["SmithGuardClient/" + version]
    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text()
    assert "releases/tag/client-v" + version + ")" in readme
    assert "smithguard_client-" + version + ".tar.gz" in readme
