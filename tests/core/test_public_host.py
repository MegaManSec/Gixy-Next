import pytest

from gixy.core.utils import is_public_host


@pytest.mark.parametrize(
    "host, public",
    [
        ("8.8.8.8", True),
        ("2606:4700:4700::1111", True),
        ("::ffff:8.8.8.8", True),
        ("example.com", True),
        ("Example.COM.", True),
        ("app.github.io", True),
        ("10.0.0.1", False),
        ("100.64.0.1", False),
        ("127.0.0.1", False),
        ("fd00::1", False),
        ("::ffff:10.0.0.1", False),
        ("localhost", False),
        ("intranet", False),
        ("nas.local", False),
        ("nas.home.arpa", False),
        ("NAS.Home.Arpa.", False),
        ("hidden.onion", False),
        ("", False),
    ],
)
def test_is_public_host(host, public):
    assert is_public_host(host) is public
