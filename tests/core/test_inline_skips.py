import io

import pytest

from gixy.core.config import Config
from gixy.core.manager import Manager

REDIRECT = "return 301 http://x.example.com/;"
SKIP = "# gixy: skip=https_downgrade_redirect"


def _plugins(server):
    config = "http {\nserver_tokens off;\nserver {\nlisten 443 ssl;\n%s\n}\n}\n" % server
    with Manager(config=Config(plugins=["https_downgrade_redirect", "version_disclosure"])) as manager:
        manager.audit("/tmp/inline.conf", io.StringIO(config), is_stdin=True)
        return sorted(plugin.name for plugin in manager.results for _ in plugin.issues)


@pytest.mark.parametrize("server,plugins", [
    (REDIRECT, ["https_downgrade_redirect"]),
    (f"{REDIRECT} {SKIP}", []),
    (f"{SKIP}\n{REDIRECT}", []),
    (f"{SKIP}\n# the target has no TLS\n{REDIRECT}", []),
    (f"{REDIRECT} # gixy: skip=origins, https_downgrade_redirect", []),
    # a block's comment covers what is inside it
    (f"{SKIP}\nlocation / {{\n{REDIRECT}\n}}", []),
    (f"{SKIP}\nlocation /a {{\n{REDIRECT}\n}}\nlocation /b {{\n{REDIRECT}\n}}", ["https_downgrade_redirect"]),
    # only the named check, on the next directive
    (f"{REDIRECT} # gixy: skip=origins", ["https_downgrade_redirect"]),
    (f"{REDIRECT} # skip=https_downgrade_redirect", ["https_downgrade_redirect"]),
    (f"{SKIP}\nroot /srv;\n{REDIRECT}", ["https_downgrade_redirect"]),
    (f"location / {{ {SKIP}\nroot /srv;\n{REDIRECT}\n}}", ["https_downgrade_redirect"]),
    (f"{REDIRECT}\n{SKIP}\nserver_tokens on;", ["https_downgrade_redirect", "version_disclosure"]),
    (f"{REDIRECT} {SKIP}\nserver_tokens on;", ["version_disclosure"]),
])
def test_a_skip_comment_turns_a_check_off_for_its_directive(server, plugins):
    assert _plugins(server) == plugins
