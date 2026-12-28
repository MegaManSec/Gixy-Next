import ipaddress
import re
from functools import cached_property

import tldextract

from gixy.core.exceptions import MalformedDirective
from gixy.core.regexp import Regexp
from gixy.core.variable import Variable, subject_boundary

_TLD = tldextract.TLDExtract(include_psl_private_domains=False, suffix_list_urls=(), cache_dir=None)

# Sentinel distinguishing "no default supplied" from an explicit default of None
# in Directive.arg().
_NO_DEFAULT = object()
_MISSING = object()

_BRACED_VARIABLE_RE = re.compile(r"\$\{\w+\}")

REDIRECT_PREFIXES = ("http://", "https://", "$scheme")
# ngx_http_send_response() puts the value in Location for these statuses only;
# for every other status it is the response body.
REDIRECT_STATUSES = ("301", "302", "303", "307", "308")


def get_overrides():
    """Get a list of all directives that override the default behavior"""
    result = {}
    for klass in Directive.__subclasses__():
        if not klass.nginx_name:
            continue

        if not klass.__name__.endswith("Directive"):
            continue

        result[klass.nginx_name] = klass
    return result


def quote_arg(arg):
    """Quote an argument that nginx would not read back as the same single token."""
    unbraced = _BRACED_VARIABLE_RE.sub("", arg)
    if (
        arg
        and arg[0] not in "#'\""
        and not any(c.isspace() or c in ";{}" for c in unbraced)
    ):
        return arg
    return '"' + re.sub(r'(\\*)"', lambda m: m.group(1) * 2 + '\\"', arg) + '"'


def is_ipv6(host, strip_brackets=True):
    """Check if a string is an IPv6 address (may include port)."""
    if strip_brackets and host.startswith("[") and "]" in host:
        host = host.split("]", 1)[0][1:]
    try:
        ipaddress.IPv6Address(host)
        return True
    except ValueError:
        return False


def is_ipv4(host, strip_port=True):
    """Check if a string is an IPv4 address (may include port)."""
    if strip_port:
        host = host.rsplit(":", 1)[0]
    try:
        ipaddress.IPv4Address(host)
        return True
    except ValueError:
        return False


class Directive:
    """Base class for all directives"""

    nginx_name = None
    is_block = False
    provide_variables = False
    skips = frozenset()  # plugins a `# gixy: skip=` comment turns off here

    def __init__(self, name, args, raw=None):
        self.name = name
        self.parent = None
        self.args = args
        self._raw = raw
        self.line = None  # Line number in source file
        self.file = None  # Source file path

    def set_parent(self, parent):
        """Set parent block for this directive"""
        self.parent = parent

    def arg(self, index, default=_NO_DEFAULT):
        """Return positional argument ``index``, like ``self.args[index]``.

        Unlike direct indexing, a missing argument raises
        :class:`~gixy.core.exceptions.MalformedDirective` (a kind of
        ``InvalidConfiguration``) rather than ``IndexError``. Callers that
        require an argument therefore signal "this directive is malformed
        input" — handled gracefully by the CLI with a distinct exit code —
        instead of crashing with a traceback. Pass ``default`` to tolerate a
        missing argument instead of raising.
        """
        try:
            return self.args[index]
        except IndexError:
            if default is not _NO_DEFAULT:
                return default
            raise MalformedDirective(
                "Directive '{0}' is missing a required argument.".format(self.name),
                directive=self,
            )

    def int_arg(self, index, default=_NO_DEFAULT):
        """Return positional argument ``index`` as an int.

        A missing or non-numeric argument raises
        :class:`~gixy.core.exceptions.MalformedDirective`, so a value nginx
        itself would reject is reported as invalid input rather than crashing
        the audit with a ``ValueError``.
        """
        value = self.arg(index, _MISSING)
        if value is _MISSING:
            if default is not _NO_DEFAULT:
                return default
            raise MalformedDirective(
                "Directive '{0}' is missing a required argument.".format(self.name),
                directive=self,
            )
        try:
            return int(value)
        except (TypeError, ValueError):
            raise MalformedDirective(
                "Directive '{0}' expects a number, got {1!r}.".format(self.name, value),
                directive=self,
            )

    @property
    def parents(self):
        """Get all parent blocks"""
        parent = self.parent
        while parent:
            yield parent
            parent = parent.parent

    @property
    def variables(self):
        """Get all variables provided by this directive"""
        raise NotImplementedError()

    def _find_recursive_flat(self, node, name):
        """Find directives named `name` under `node` where self_context == False"""
        for child in getattr(node, "children", []):
            if child.name == name:
                yield child
            if getattr(child, "is_block", False):
                # Only flatten through non-self_context blocks (if/include/map/geo)
                if not getattr(child, "self_context", True):
                    yield from self._find_recursive_flat(child, name)
                # else: stop at real context boundary

    def find_declarative_directives_in_scope(self, name, ancestors=True):
        """Find declarative directives in the current scope, optionally from all ancestors too"""
        node = self
        parent = self.parent
        while parent:
            for child in parent.children:
                if child.name == name:
                    yield child

                if child.is_block and not child.self_context:
                    yield from self._find_recursive_flat(child, name)

                if child is node:
                    break

            if not ancestors:
                break

            node, parent = parent, parent.parent

    def find_imperative_directives_in_scope(self, name, ancestors=True):
        """Find imperative directives in the current scope, optionally from all ancestors too"""
        for parent in self.parents:
            yield from parent.find(name, flat=False)
            if not ancestors:
                break

    def find_single_directive_in_scope(self, name):
        """Find a single directive in the current scope"""
        for parent in self.parents:
            directive = parent.some(name, flat=False)
            if directive:
                return directive
        return None

    def __str__(self):
        return f"{self.name} {' '.join(quote_arg(a) for a in self.args)};"


class AddHeaderDirective(Directive):
    """The add_header directive is used to add a header to the response"""

    nginx_name = "add_header"

    def __init__(self, name, args):
        super(AddHeaderDirective, self).__init__(name, args)
        self.header = args[0].lower()
        self.value = args[1]
        self.headers = {self.header: self.value}
        self.always = False
        if len(args) > 2 and args[2] == "always":
            self.always = True


class MoreSetHeadersDirective(Directive):
    """
    Syntax:	more_set_headers 'Foo: bar' 'Baz: bah';
    """

    nginx_name = "more_set_headers"

    @staticmethod
    def parse_headers(args):
        result = {}
        skip_next = False
        for arg in args:
            if arg in ["-s", "-t"]:
                # Mark to skip the next value because it's not a header
                skip_next = True
            elif arg.startswith("-"):
                # Skip any options
                continue
            elif skip_next:
                skip_next = False
            elif not skip_next:
                # Now it's a header in format "Header: value" or "Header:" or just "Header" (for clearing)
                parts = arg.split(":", 1)
                header = parts[0]
                value = ""
                if len(parts) > 1 and parts[1].strip():
                    # strip only whitespace character from left side, preserving newlines
                    # this is needed to support multiline headers
                    value = parts[1].lstrip(" ")
                result[header] = value
        return result

    def get_headers(self):
        return MoreSetHeadersDirective.parse_headers(self.args)

    def __init__(self, name, args):
        super().__init__(name, args)
        self.headers = self.get_headers()
        # first header is the main header name
        self.header = list(self.headers.keys())[0]
        # value is
        self.value = self.headers[self.header]


def _preceding_rewrites(directive):
    """The `rewrite` directives that run before `directive` in its rewrite phase, `if` blocks included."""
    node = directive
    for parent in directive.parents:
        for child in parent.children:
            if child is node:
                break
            if child.name == "rewrite":
                yield child
            elif child.is_block and not child.self_context:
                yield from child.find("rewrite", flat=True)
        if parent.self_context:
            return
        node = parent


class MoreClearHeadersDirective(Directive):
    """
    Syntax: more_clear_headers 'Foo' 'Baz*';
    """

    nginx_name = "more_clear_headers"

    def __init__(self, name, args):
        super().__init__(name, args)
        self.headers = dict.fromkeys(MoreSetHeadersDirective.parse_headers(args), "")


class SetDirective(Directive):
    nginx_name = "set"
    provide_variables = True

    def __init__(self, name, args):
        super(SetDirective, self).__init__(name, args)
        self.variable = args[0].lstrip("$").lower()
        self.value = args[1]

    @property
    def variables(self):
        return [Variable(name=self.variable, value=self.value, provider=self)]

    @property
    def escapes_captures(self):
        """Whether NGINX URL-escapes the numbered captures this `set` copies from a quoted URI: it does unless an
        earlier `rewrite` can match and continue, which clears the script engine's quote flag."""
        return all(rewrite.stops_processing for rewrite in _preceding_rewrites(self))


class AuthRequestSetDirective(Directive):
    nginx_name = "auth_request_set"
    provide_variables = True

    def __init__(self, name, args):
        super().__init__(name, args)
        self.variable = args[0].lstrip("$").lower()
        self.value = args[1]

    @property
    def variables(self):
        return [Variable(name=self.variable, value=self.value, provider=self)]


class PerlSetDirective(Directive):
    """The perl_set directive is used to set a value of a variable to a value"""

    nginx_name = "perl_set"
    provide_variables = True

    def __init__(self, name, args):
        super().__init__(name, args)
        self.variable = args[0].lstrip("$").lower()
        self.value = args[1]

    @property
    def variables(self):
        return [Variable(name=self.variable, provider=self, have_script=False)]


class SetByLuaDirective(Directive):
    nginx_name = "set_by_lua"
    provide_variables = True

    def __init__(self, name, args):
        super().__init__(name, args)
        self.variable = args[0].lstrip("$").lower()
        self.value = args[1]

    @property
    def variables(self):
        return [Variable(name=self.variable, provider=self, have_script=False)]


class ReturnDirective(Directive):
    nginx_name = "return"

    @property
    def redirect_target(self):
        """The Location sent, or None when the response is not a redirect."""
        if len(self.args) == 1:
            return self.args[0] if self.args[0].startswith(REDIRECT_PREFIXES) else None
        if len(self.args) >= 2 and self.args[0] in REDIRECT_STATUSES:
            return self.args[1]
        return None


class RewriteDirective(Directive):
    nginx_name = "rewrite"
    provide_variables = True

    def __init__(self, name, args):
        super().__init__(name, args)
        self.pattern = args[0]
        self.replace = args[1]
        self.flag = None
        if len(args) > 2:
            self.flag = args[2]

    @cached_property
    def _regexp(self):
        return Regexp(self.pattern, case_sensitive=True)

    @property
    def redirects(self):
        return self.flag in ("redirect", "permanent") or self.replace.startswith(REDIRECT_PREFIXES)

    @property
    def redirect_target(self):
        """The Location sent, or None when the replacement is not a redirect."""
        return self.replace if self.redirects else None

    @property
    def stops_processing(self):
        return self.flag in ("last", "break") or self.redirects

    @property
    def variables(self):
        boundary = subject_boundary("$uri")
        return [
            Variable(name=name, value=group, boundary=boundary, provider=self)
            for name, group in self._regexp.groups.items()
        ]


class RootDirective(Directive):
    """The root directive is used to define a directory that will hold the files."""

    nginx_name = "root"
    provide_variables = True

    def __init__(self, name, args):
        super().__init__(name, args)
        self.path = args[0]

    @property
    def variables(self):
        return [Variable(name="document_root", value=self.path, provider=self)]


class AliasDirective(Directive):
    nginx_name = "alias"

    def __init__(self, name, args):
        super().__init__(name, args)
        self.path = args[0]


class ResolverDirective(Directive):
    """
    Syntax:	resolver address ... [valid=time] [ipv4=on|off] [ipv6=on|off] [status_zone=zone];
    """

    nginx_name = "resolver"

    @cached_property
    def _external_nameservers(self):
        external_nameservers = []
        suffix_cache = {}
        for addr in self.addresses:
            ip_candidate = addr
            if addr.startswith("[") and "]" in addr:
                ip_candidate = addr.split("]", 1)[0][1:]  # [::1]:53 -> ::1
            elif addr.count(":") == 1:
                ip_candidate = addr.rsplit(":", 1)[
                    0
                ]  # 1.2.3.4:53 -> 1.2.3.4 (or name:53 -> name)

            try:
                ip = ipaddress.ip_address(ip_candidate)  # is it even an ip address?
            except ValueError:
                host = ip_candidate.rstrip(".")  # example.com. -> example.com
                suffix = suffix_cache.get(host)
                if suffix is None:
                    suffix = _TLD(host).suffix
                    suffix_cache[host] = suffix
                if not suffix:
                    continue  # Non-registerable hostname
                external_nameservers.append(addr)
                continue

            ip = getattr(ip, "ipv4_mapped", None) or ip
            if ip.is_global:
                external_nameservers.append(addr)
        return external_nameservers

    def __init__(self, name, args):
        super().__init__(name, args)
        addresses = []
        for arg in args:
            if "=" in arg:
                continue
            addresses.append(arg)
        self.addresses = addresses

    def get_external_nameservers(self):
        """Get a list of external nameservers used by the resolver directive"""
        return self._external_nameservers


class MapDirective(Directive):
    """
    map $source $destination {
        default value; <- this part
        key     value; <- this part
    }

    geo [$remote_addr] $destination {
      default        ZZ; <-- this part.
      include        conf/geo.conf; <-- this part.
      delete         127.0.0.0/16; <-- this part.
      proxy          192.168.100.0/24; <-- this part.
      proxy          2001:0db8::/32; <-- this part.
      key            value; <-- this part.
    }
    """

    nginx_name = "map"  # XXX: Also used for "geo". Could also work for "charset_map"
    provide_variables = True

    def __init__(self, source, destination):
        super().__init__(source, destination)
        self.src_val = source
        self.dest_val = (
            destination[0] if destination and len(destination) == 1 else None
        )
        self.regex = None
        self.hostnames = False

        if self.is_regex:
            if self.src_val.startswith("~*"):
                pattern = self.src_val[2:]
                cs = False
            else:
                pattern = self.src_val[1:]
                cs = True
            self.regex = Regexp(pattern, case_sensitive=cs)

    def __str__(self):
        map_str = quote_arg(self.src_val)
        if self.dest_val is not None:
            map_str += f" {quote_arg(self.dest_val)}"
        map_str += ";"
        return map_str

    @property
    def is_regex(self):
        return self.src_val.startswith("~")

    @property
    def block(self):
        """The `map` block this entry belongs to, through any `include`; None for a `geo` entry."""
        return next((parent for parent in self.parents if parent.nginx_name == "map"), None)

    @property
    def variables(self):
        if not self.regex or self.block is None:
            return []

        boundary = subject_boundary(self.block.source)
        return [
            Variable(name=name, value=group, provider=self, boundary=boundary, ctx=self)
            for name, group in self.regex.groups.items()
        ]
