import pytest

from smithguard.debian_identity import debian_identity


@pytest.mark.parametrize("suffix", ["security update", "regression update", "incomplete fix"])
def test_debian_title(suffix):
    assert debian_identity("DSA-6689-2 strongswan - " + suffix) == ("DSA-6689-2", "strongswan")


@pytest.mark.parametrize(
    "bad",
    [
        "DSA-6689 strongswan - incomplete fix",
        "DSA-6689-2 strongswan - unknown",
        "DSA-6689-2 strongswan - incomplete fix\n",
        "DSA-6689-2 * - security update",
    ],
)
def test_unknown_or_ambiguous_identity(bad):
    assert debian_identity(bad) is None
