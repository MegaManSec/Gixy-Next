import re

import gixy
from gixy.core.utils import (
    bare_variable_name,
    enclosing_module,
    is_public_host,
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
    HOST_RE = re.compile(
        r"http://(?:\[([\da-f:.]+)\]|([\w.-]+))(?::\d+)?(?:[/?#]|\$\{?(?:request_|document_)?uri\b|$)", re.IGNORECASE
    )
    ACME_RE = re.compile(r"\^?/\\?\.well-known/acme-challenge\b")
    # set for every TLS connection
    TLS_ONLY = ("ssl_protocol", "ssl_cipher")
    MATCH_ALL_RE = re.compile(r"\^?/?(?:\(?\.\*\)?\$?)?")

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
            self._tls_sockets = tls_sockets(root.find_all_contexts_of_type("server"))
        listens = [listen for listen in directive.find("listen") if is_tls_listen(listen, self._tls_sockets)]
        ports = dict.fromkeys(split_address_port(listen.args[0])[1] for listen in listens)
        redirects = dict.fromkeys(redirect for port in ports for redirect in self._reached(directive, port))
        for redirect in redirects:
            self.add_issue(
                directive=[listens[0], redirect],
                reason="An HTTPS request to this server can be redirected to a plain `http://` URL.",
            )

    def _reached(self, server, port):
        """Yield the redirects to `http://` that an HTTPS request to `port` can reach."""
        tls = {"scheme": "https", "https": "on", "server_port": port and str(port)}
        tls.update(dict.fromkeys(self.TLS_ONLY, "set"))
        last = yield from self._run(server, tls)
        if last is None or not (last.name == "return" or last.name == "rewrite" and last.redirects):
            for location in server.find_all_contexts_of_type("location"):
                yield from self._run(location, tls)

    def _downgrades(self, directive):
        """Whether a `return` or `rewrite` redirects to `http://` on a public host, other than for an ACME
        HTTP-01 challenge, which the CA requests over plain HTTP."""
        target = directive.redirect_target or ""
        if not target.lower().startswith("http://"):
            return False
        host = self.HOST_RE.match(target)
        if host and not is_public_host((host[1] or host[2]).rstrip(".")):
            return False
        if directive.name == "rewrite" and self.ACME_RE.match(directive.pattern):
            return False
        return not any(parent.name == "location" and self.ACME_RE.match(parent.path) for parent in directive.parents)

    def _run(self, block, tls):
        """Yield the redirects to `http://` among the rewrite directives of `block`, in the order NGINX
        runs them; returns the directive that always ends them, or None."""
        for child in block.children:
            if child.name == "if":
                name = bare_variable_name(child.variable)
                value = tls.get(name)
                if name in self.TLS_ONLY and child.operand and (child.is_regex or child.value):
                    value = None
                entered = None if value is None else child.enters(value)
                if entered is False:
                    continue
                last = yield from self._run(child, tls)
                if last and entered:
                    return last
            elif child.name == "break":
                return child
            elif child.name in ("return", "rewrite"):
                if self._downgrades(child):
                    yield child
                if child.name == "return" or child.stops_processing and self.MATCH_ALL_RE.fullmatch(child.pattern):
                    return child
        return None
