import gixy
from gixy.core.utils import is_public_host
from gixy.plugins.plugin import Plugin


class resolver_external(Plugin):
    """
    Syntax for the directive: resolver 127.0.0.1 [::1]:5353 valid=30s;
    """

    summary = "Using external DNS nameservers for resolver."
    severity = gixy.severity.MEDIUM
    description = (
        "Using external nameservers allows an attacker to send spoofed DNS replies to poison the resolver cache, "
        "causing NGINX to proxy requests to an arbitrary upstream server."
    )
    help_url = "https://gixy.io/plugins/resolver_external/"
    directives = ["resolver"]

    def audit(self, directive):
        bad_nameservers = [address for address in directive.addresses if is_public_host(self._host(address))]
        if bad_nameservers:
            self.add_issue(
                directive=directive,
                reason="Resolver uses external DNS servers: `{dns_servers}`.".format(
                    dns_servers=", ".join(bad_nameservers)
                ),
            )

    @staticmethod
    def _host(address):
        """The address or name of a nameserver, without brackets or port."""
        if address.startswith("[") and "]" in address:
            return address.split("]", 1)[0][1:]
        if address.count(":") == 1:
            return address.rsplit(":", 1)[0]
        return address
