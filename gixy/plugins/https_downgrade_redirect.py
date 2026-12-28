import re

import gixy
from gixy.core.utils import (
    bare_variable_name,
    enclosing_module,
    is_tls_listen,
    split_address_port,
    tls_sockets,
)
from gixy.plugins.plugin import Plugin


class https_downgrade_redirect(Plugin):
    """
    Insecure example:
        server {
            listen 443 ssl;
            return 301 http://www.example.com$request_uri;
        }
    """

    summary = "HTTPS requests are redirected to plain HTTP."
    severity = gixy.severity.MEDIUM
    description = (
        "A redirect from HTTPS to an http:// URL makes the client send its next request unencrypted, so anyone "
        "on the network path can read or change it. Redirect to https:// instead."
    )
    help_url = "https://gixy.io/plugins/https_downgrade_redirect/"
    directives = ["server"]
    REDIRECT_STATUSES = ("301", "302", "303", "307", "308")
    PLAIN_HTTP_RE = re.compile(
        r"http://(?!(?:localhost|127\.[\d.]+|\[::1\]|[^/:?#]+\.onion)(?:[:/?#$]|$))", re.IGNORECASE
    )

    def __init__(self, config):
        super().__init__(config)
        self._tls_sockets = None

    def audit(self, directive):
        if not directive.is_block:
            return
        module = enclosing_module(directive)
        if module is not None and module.name != "http":
            return
        if self._tls_sockets is None:
            root = list(directive.parents)[-1]
            self._tls_sockets = tls_sockets(list(root.find_all_contexts_of_type("server")))
        listens = [listen for listen in directive.find("listen") if is_tls_listen(listen, self._tls_sockets)]
        if not listens:
            return
        tls_values = {
            "scheme": ["https"],
            "https": ["on"],
            "server_port": [str(split_address_port(listen.args[0])[1]) for listen in listens],
        }
        for redirect in self._downgrades(directive, tls_values):
            self.add_issue(
                directive=[listens[0], redirect],
                reason="An HTTPS request to this server can be redirected to a plain `http://` URL.",
            )

    def _downgrades(self, block, tls_values):
        """Yield the redirects to `http://` that an HTTPS request can reach in `block`, in the order
        NGINX runs them; returns True when no HTTPS request gets past the block's own directives."""
        for child in block.children:
            if child.name == "if":
                values = tls_values.get(bare_variable_name(child.variable))
                if values and not any(self._enters(child, value) for value in values):
                    continue
                answered = yield from self._downgrades(child, tls_values)
                if answered and values:
                    return True
            elif child.name == "return":
                if self._is_redirect(child) and self.PLAIN_HTTP_RE.match(child.args[-1]):
                    yield child
                return True
            elif child.name == "break":
                return True
            elif child.name == "rewrite" and child.redirects and self.PLAIN_HTTP_RE.match(child.replace):
                yield child
        for location in block.find("location"):
            yield from self._downgrades(location, tls_values)
        return False

    @classmethod
    def _is_redirect(cls, directive):
        return len(directive.args) == 1 or directive.args[0] in cls.REDIRECT_STATUSES

    @staticmethod
    def _enters(block, value):
        """Whether `value` satisfies the condition of an `if`; a regular expression counts as not satisfied."""
        return {None: True, "=": value == block.value, "!=": value != block.value}.get(block.operand, False)
