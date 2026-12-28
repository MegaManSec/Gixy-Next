import logging
import re
from urllib.parse import urlparse

import gixy
from gixy.core.regexp import PARSE_ERRORS, Regexp, RegexpTooComplex
from gixy.core.utils import (
    bare_variable_name,
    is_error_return,
    registrable_domain,
    resolve_inherited_list,
    resolve_variable_chain,
)
from gixy.core.variable import EXTRACT_RE
from gixy.directives.block import MapBlock
from gixy.directives.directive import (
    AddHeaderDirective,
    MapDirective,
    MoreClearHeadersDirective,
    MoreSetHeadersDirective,
    RootDirective,
    SetDirective,
)
from gixy.plugins.plugin import Plugin

LOG = logging.getLogger(__name__)


class origins(Plugin):
    r"""
    Insecure examples:
        # Insecure referer, allows https://metrika-hacked-yandex.ru/
        if ($http_referer !~ "^https://([^/])+metrika.*yandex\.ru/") {
            add_header X-Frame-Options SAMEORIGIN;
        }
        # Invalid header, origin cannot contain a path
        if ($http_origin !~ "^https://yandex\.ru/$") {
            add_header X-Frame-Options SAMEORIGIN;
        }
        # Invalid header, 'referrer' is the wrong spelling.
        if ($http_referrer !~ "^https://yandex\.ru/") {
            add_header X-Frame-Options SAMEORIGIN;
        }
        # Insecure origin header, allows https://sub-yandex.ru
        if ($http_origin !~ "^https://sub.yandex.ru$") {
            add_header X-Frame-Options SAMEORIGIN;
        }
        # Insecure origin header, allows http://sub.yandex.ru (when using --origins-https-only True)
        if ($http_origin !~ "^https?://sub\.yandex\.ru$") {
            add_header X-Frame-Options SAMEORIGIN;
        }
        # Insecure origin header, allows https://yahoo\.com (when using --origins-domains yandex.com)
        if ($http_origin !~ "^https://yahoo\.com$") {
            add_header X-Frame-Options SAMEORIGIN;
        }
    """

    summary = 'Validation regex for "origin" or "referer" matches untrusted domain or invalid value.'
    severity_invalid_header = gixy.severity.LOW
    severity_insecure_referer = gixy.severity.MEDIUM
    severity_reflection = gixy.severity.MEDIUM
    severity_insecure_origin = gixy.severity.HIGH
    description = "Improve the regular expression to match only correct and trusted referers and origins."
    help_url = "https://gixy.io/plugins/origins/"
    directives = ["if"]
    supports_full_config = True
    MAX_FLAG_LENGTH = 1024
    options = {"domains": ["*"], "https_only": False, "lower_hostname": True}
    options_help = {
        "domains": (
            "Comma-separated list of trusted registrable domains. Origins/referers "
            "that may match a different domain are flagged as insecure. "
            'Use "*" to skip domain allowlisting'
        ),
        "https_only": "Boolean. Only allow https scheme in origins/referers when true.",
        "lower_hostname": "Boolean. Normalize hostnames to lowercase prior to validation.",
    }

    def __init__(self, config):
        super(origins, self).__init__(config)

        self.directive_type = None
        self.insecure_set = set()
        self.invalid_set = set()
        self._allowlists = {}

        self.allowed_domains = None
        domains = self.config.get("domains")
        if domains and domains[0] and domains[0] != "*":
            self.allowed_domains = tuple(domains)

        self.https_only = bool(self.config.get("https_only"))
        self.lower_hostname = bool(self.config.get("lower_hostname"))
        self.lower_hostname_pattern = re.compile(r"^[a-z0-9.:\[\]-]+$")  # :][ for IPv6

    def same_origin(self, i, j):
        return bool(i and j) and registrable_domain(i) == registrable_domain(j)

    def parse_url(self, url):
        try:
            parsed_url = urlparse(url)
            if not parsed_url.hostname or not parsed_url.scheme:
                # Attempt to fixup the url for the second pass
                # e.g. 'domain.com$', 'google.com/lol', '/lol$'
                # should become 'https://def.comdomain.com',
                # 'https://def.comgoogle.com/lol', and 'https://def.comabc.com/lol'.
                if url[0] == "/":
                    url = "abc.com" + url
                if "://" not in url:
                    url = "https://def.com" + url
                self.insecure_set.add(url)
                return

            if self.https_only and parsed_url.scheme != "https":
                self.insecure_set.add(url)
                return

            if parsed_url.scheme not in {"http", "https"}:
                self.insecure_set.add(url)
                return

            return parsed_url
        except (TypeError, ValueError, IndexError):
            # IndexError: url[0] above on an empty candidate (e.g. generated
            # from a fully-optional pattern like '^(http://mysite.com)?$').
            self.invalid_set.add(url)

    def _analyze(self, pattern, case_sensitive, name):
        self.insecure_set = set()
        self.invalid_set = set()

        try:
            regexp = Regexp(pattern, case_sensitive=case_sensitive)
            candidates = list(regexp.generate("`", anchored=True, max_repeat=5))
        except PARSE_ERRORS:
            return False
        except RegexpTooComplex as e:
            LOG.warning("Regex too complex to analyze: %s (%s)", pattern, str(e))
            return False
        for candidate_match in candidates:
            if candidate_match == "^$":  # no Origin or Referer sent
                continue
            try:
                candidate_match = candidate_match.encode("idna").decode()
            except UnicodeError:
                # Generated candidate isn't a valid DNS string (empty label,
                # over-long label, etc., per RFC 3490). Python 3.11+ rejects
                # these strictly; older versions tolerated them. Keep the raw
                # value — downstream sanitisation and parse_url handle it.
                pass

            candidate_match = re.sub(
                r'[^A-Za-z0-9\-._~:/?#\[\]@!$&\'()*+,;=`^%"]', "`", candidate_match
            )

            base_mutant_raw = candidate_match.lstrip("^").rstrip("$")
            base_mutant_parsed = self.parse_url(base_mutant_raw)
            if not base_mutant_parsed:
                continue
            base_hostname = base_mutant_parsed.hostname

            suffix_mutant_raw = candidate_match.lstrip("^")
            if suffix_mutant_raw.endswith("$"):
                suffix_mutant_raw = suffix_mutant_raw.rstrip("$")
            else:
                suffix_mutant_raw += ".evil.com"
            suffix_mutant_parsed = self.parse_url(suffix_mutant_raw)
            if not suffix_mutant_parsed:
                continue
            suffix_hostname = suffix_mutant_parsed.hostname
            if not self.same_origin(base_hostname, suffix_hostname):
                self.insecure_set.add(suffix_mutant_raw)
                continue

            prefix_mutant_raw = candidate_match.rstrip("$")
            if prefix_mutant_raw.startswith("^"):
                prefix_mutant_raw = prefix_mutant_raw.lstrip("^")
            else:
                if name == "referer":
                    prefix_mutant_raw = "http://evil.com/?" + prefix_mutant_raw
                else:
                    prefix_mutant_raw = "http://evil.com" + prefix_mutant_raw
            prefix_mutant_parsed = self.parse_url(prefix_mutant_raw)
            if not prefix_mutant_parsed:
                continue
            prefix_hostname = prefix_mutant_parsed.hostname
            if not self.same_origin(base_hostname, prefix_hostname):
                self.insecure_set.add(prefix_mutant_raw)
                continue

            base_hostname_filled = base_hostname.replace("`", "a")
            suffix_hostname_filled = suffix_hostname.replace("`", "b")
            prefix_hostname_filled = prefix_hostname.replace("`", "c")

            base_mutant_raw_filled = base_mutant_raw.replace("`", "a")
            suffix_mutant_raw_filled = suffix_mutant_raw.replace("`", "b")
            prefix_mutant_raw_filled = prefix_mutant_raw.replace("`", "c")

            if not self.same_origin(base_hostname, base_hostname_filled):
                self.insecure_set.add(base_mutant_raw_filled)
                continue

            if not self.same_origin(base_hostname_filled, suffix_hostname_filled):
                self.insecure_set.add(suffix_mutant_raw_filled)
                continue

            if not self.same_origin(base_hostname_filled, prefix_hostname_filled):
                self.insecure_set.add(prefix_mutant_raw_filled)
                continue

            if self.allowed_domains:
                if not any(
                    self.same_origin(base_hostname_filled, d)
                    for d in self.allowed_domains
                ):
                    self.insecure_set.add(base_mutant_raw_filled)
                    continue
                if not any(
                    self.same_origin(suffix_hostname_filled, d)
                    for d in self.allowed_domains
                ):
                    self.insecure_set.add(suffix_mutant_raw_filled)
                    continue
                if not any(
                    self.same_origin(prefix_hostname_filled, d)
                    for d in self.allowed_domains
                ):
                    self.insecure_set.add(prefix_mutant_raw_filled)
                    continue

            if self.lower_hostname:
                if not self.lower_hostname_pattern.fullmatch(
                    base_mutant_parsed.netloc.replace("`", "a")
                ):
                    self.invalid_set.add(base_mutant_raw_filled)
                    continue
                if not self.lower_hostname_pattern.fullmatch(
                    suffix_mutant_parsed.netloc.replace("`", "b")
                ):
                    self.invalid_set.add(suffix_mutant_raw_filled)
                    continue
                if not self.lower_hostname_pattern.fullmatch(
                    prefix_mutant_parsed.netloc.replace("`", "c")
                ):
                    self.invalid_set.add(prefix_mutant_raw_filled)
                    continue

            if name == "origin":
                if (
                    len(
                        base_mutant_parsed.path
                        + base_mutant_parsed.params
                        + base_mutant_parsed.query
                        + base_mutant_parsed.fragment
                    )
                    > 0
                ):
                    self.invalid_set.add(base_mutant_raw_filled)
                    continue
                if (
                    len(
                        suffix_mutant_parsed.path
                        + suffix_mutant_parsed.params
                        + suffix_mutant_parsed.query
                        + suffix_mutant_parsed.fragment
                    )
                    > 0
                ):
                    self.invalid_set.add(suffix_mutant_raw_filled)
                    continue
                if (
                    len(
                        prefix_mutant_parsed.path
                        + prefix_mutant_parsed.params
                        + prefix_mutant_parsed.query
                        + prefix_mutant_parsed.fragment
                    )
                    > 0
                ):
                    self.invalid_set.add(prefix_mutant_raw_filled)
                    continue

        if self.insecure_set:
            for url in self.insecure_set.copy():
                try:
                    parsed_url = urlparse(url)
                    if not parsed_url.scheme or not parsed_url.hostname:
                        self.invalid_set.add(url)
                        self.insecure_set.remove(url)
                        continue
                    if name == "origin":
                        if (
                            len(
                                parsed_url.path
                                + parsed_url.params
                                + parsed_url.query
                                + parsed_url.fragment
                            )
                            > 0
                        ):
                            self.invalid_set.add(url)
                            self.insecure_set.remove(url)
                except (TypeError, ValueError):
                    continue
        return True

    def _is_allowlist(self, pattern, case_sensitive):
        """Whether a regex passes the checks, so it matches only trusted origins."""
        key = (pattern, case_sensitive)
        if key not in self._allowlists:
            analyzed = self._analyze(pattern, case_sensitive, "origin")
            self._allowlists[key] = analyzed and not (self.insecure_set or self.invalid_set)
        return self._allowlists[key]

    def _analyze_and_report(self, pattern, case_sensitive, name, directive):
        if not self._analyze(pattern, case_sensitive, name):
            return

        severity = (
            self.severity_insecure_origin
            if name == "origin"
            else self.severity_insecure_referer
        )

        if self.insecure_set:
            invalids = ", ".join(sorted(self.insecure_set)).replace("`", "a")
            reason = "Regex matches insecure `{value}` as a valid {name}.".format(
                value=invalids, name=name
            )
            self.add_issue(directive=directive, reason=reason, severity=severity)

        if self.invalid_set:
            invalids = '", "'.join(sorted(self.invalid_set)).replace("`", "a")
            reason = 'Regex matches invalid "{value}" as a valid {name}.'.format(
                value=invalids, name=name
            )
            if name == "origin":
                reason += " Origin headers must be in the format <scheme>://<hostname>[:port] with no path."
            else:
                reason += " Referer headers should use absolute URLs including a scheme and hostname."
            if self.lower_hostname:
                reason += " Scheme and hostname should be lowercase."
            self.add_issue(
                directive=directive,
                reason=reason,
                severity=self.severity_invalid_header,
            )

    def audit(self, directive):
        self.directive_type = directive.variable

        if directive.operand not in ["~", "~*", "!~", "!~*"]:
            return

        if self.directive_type not in [
            "$http_referer",
            "$http_origin",
            "$http_referrer",
        ]:
            return

        if self.directive_type == "$http_referrer":
            reason = (
                "Incorrect header `$http_referrer`; use `$http_referer`. "
                "Browsers send `Referer`, so this check never sees it."
            )
            self.add_issue(
                directive=directive,
                reason=reason,
                severity=self.severity_invalid_header,
            )
            return

        case_sensitive = directive.operand in ["~", "!~"]
        name = self.directive_type.split("_")[1]
        self._analyze_and_report(directive.value, case_sensitive, name, directive)

    @staticmethod
    def _is_origin_reflection(value):
        """True if a (quote-stripped) value is a bare reflection of $http_origin."""
        return value.lstrip("$").strip("{}").lower() == "http_origin"

    def _report_reflection(self, node, hops=()):
        """Flag unconditional reflection of the request Origin into Access-Control-Allow-Origin:
        HIGH when the response also allows credentials, MEDIUM otherwise."""
        credentials = self._allows_credentials(node)
        reason = (
            "Reflecting `$http_origin` into `Access-Control-Allow-Origin` allows any origin to pass the CORS "
            "check{0}. Echo only origins from a trusted allowlist."
        ).format(", and the response allows credentials" if credentials else "")
        self.add_issue(
            directive=[*hops, node],
            reason=reason,
            severity=self.severity_insecure_origin if credentials else self.severity_reflection,
        )

    def _allows_credentials(self, node):
        """True when `Access-Control-Allow-Credentials: true` is also set on a response `node`
        adds its header to: in its block or any block below it that still inherits `node`,
        by the `add_header` list in effect there or the headers-more commands that decide it."""
        for block in self._blocks_below(node.parent):
            headers = resolve_inherited_list(block, "add_header", "add_header_inherit")
            more = self._more_headers(block)
            if node not in headers and node not in more:
                continue
            if node in more and all(
                node is not directive for directive, _ in self._deciding(more, "access-control-allow-origin")
            ):
                continue
            credentials = [
                *self._header_directives(headers, "access-control-allow-credentials"),
                *self._deciding(more, "access-control-allow-credentials"),
            ]
            if any(value.strip().strip("\"'") == "true" for _, value in credentials):
                return True
        return False

    @staticmethod
    def _more_headers(block):
        """headers-more commands run for a response from `block`: those of enclosing scopes first, then its own."""
        scopes = (*reversed(list(block.parents)), block)
        return [
            directive
            for scope in scopes
            for directive in scope.children
            if isinstance(directive, (MoreSetHeadersDirective, MoreClearHeadersDirective))
        ]

    @classmethod
    def _deciding(cls, more, header):
        """(directive, value) for the last headers-more command that always applies to `header`,
        and for later ones with an option such as `-s` or `-t`, which may not apply."""
        result = []
        for directive, value in cls._header_directives(more, header):
            if not any(arg.startswith("-") for arg in directive.args):
                result = []
            result.append((directive, value))
        return result

    @classmethod
    def _blocks_below(cls, block):
        yield block
        for child in block.children:
            if child.is_block:
                yield from cls._blocks_below(child)

    def _has_origin_allowlist(self, directive):
        return (
            self._in_origin_if(directive)
            or any(parent.name == "if" and self._flag_excludes_untrusted(parent) for parent in directive.parents)
            or self._has_origin_guard(directive)
        )

    def _in_origin_if(self, directive):
        """Inside an `if` that only an allowlisted Origin enters."""
        for parent in directive.parents:
            if parent.name != "if" or not self._is_origin_reflection(parent.variable or ""):
                continue
            # Positive regex guards that pass audit()'s checks restrict reflection
            # to an allowlist; negative matches and unrelated conditions do not.
            if parent.operand in ("~", "~*"):
                if self._is_allowlist(parent.value, parent.operand == "~"):
                    return True
            if (
                parent.operand == "="
                and parent.value.startswith(("http://", "https://"))
                and "$" not in parent.value
            ):
                return True
        return False

    def _flag_excludes_untrusted(self, block):
        """An `if` on a flag whose value for an untrusted Origin, assigned by `set` or a map, fails the condition."""
        name = bare_variable_name(block.variable)
        if block.operand not in (None, "=", "!="):
            return False
        if name not in self._set_names:
            return self._origin_map_decides(block, enters=False)
        if name in self._other_names:
            return False
        scopes = list(block.parents)
        server = next((scope for scope in scopes if scope.name == "server"), self._root)
        first = server.find("set", flat=True)
        last = [sd for scope in reversed(scopes[:scopes.index(server)]) for sd in scope.find("set", flat=True)]
        between = [sd for sd in server.find_recursive("set") if all(sd is not own for own in first + last)]
        location = next((scope for scope in scopes if scope.name == "location"), None)
        if location is not None and name in self._replaced(location, block):
            between = []
        sets = [sd for sd in first + between + last if isinstance(sd, SetDirective) and sd.variable == name]
        values = {""}
        for sd in sets:
            if self._in_origin_if(sd):
                continue
            values |= {EXTRACT_RE.sub(lambda m: value if m[1].strip("{}").lower() == name else m[0], sd.value)
                       for value in values}
            if sum(map(len, values)) > self.MAX_FLAG_LENGTH or any("$" in value for value in values):
                return False
        return all(block.enters(value) is False for value in values)

    def _has_origin_guard(self, directive):
        """An `if` in the serving location or its server that returns an error for every origin outside an allowlist."""
        scopes = [
            next((parent for parent in directive.parents if parent.name == name), None)
            for name in ("location", "server")
        ]
        for scope in filter(None, scopes):
            if scope.name == "location" and scope.find_recursive("location"):
                continue
            unseen = scope.name == "server" and scopes[0] is not None and not self._named_error_page(scope)
            for block in scope.children:
                returns = block.find("return") if block.name == "if" else []
                if returns and is_error_return(returns[0]) and self._untrusted_enters(block):
                    return True
                steps = [step for step in self._steps(block) if not (unseen and self._answers(step))]
                if any(map(self._ends_rewrite, steps)):
                    break
        return False

    @staticmethod
    def _steps(node):
        return node.children if node.name == "if" else [node]

    @staticmethod
    def _named_error_page(server):
        """Whether an `error_page` in effect at `server` level sends a response to a named location."""
        return any(
            error_page.args[-1].startswith("@")
            for scope in (server, *server.parents)
            for error_page in scope.find("error_page")
        )

    @staticmethod
    def _answers(directive):
        """A `return` or redirecting `rewrite` that answers the request without an error."""
        if directive.name == "rewrite":
            return directive.redirects
        return directive.name == "return" and not is_error_return(directive)

    @classmethod
    def _ends_rewrite(cls, directive):
        """A directive that can keep a request from the rest of its block without answering it with an error."""
        if directive.name == "rewrite":
            return directive.stops_processing
        return directive.name == "break" or cls._answers(directive)

    def _untrusted_enters(self, block):
        """An `if` that every Origin outside an allowlist enters."""
        if not self._is_origin_reflection(block.variable or ""):
            return self._origin_map_decides(block, enters=True)
        if block.operand in ("!~", "!~*"):
            return self._is_allowlist(block.value, block.operand == "!~")
        return block.operand == "!=" and block.value.startswith(("http://", "https://")) and "$" not in block.value

    def _cleared_for_untrusted(self, sd):
        """A `set` whose value an `if` further down the same block replaces with a literal for every untrusted
        Origin, with nothing in between that ends the rewrite phase early."""
        siblings = sd.parent.children
        for block in siblings[siblings.index(sd) + 1:]:
            clears = block.name == "if" and self._untrusted_enters(block)
            for step in self._steps(block):
                if clears and isinstance(step, SetDirective) and step.variable == sd.variable:
                    return "$" not in step.value
                if self._ends_rewrite(step):
                    return False
        return False

    @staticmethod
    def _assigned_names(root):
        """Names of the variables that `set` assigns, and of those anything else provides."""
        by_set, other = set(), set()
        pending = [root]
        while pending:
            for node in pending.pop().children:
                if node.is_block:
                    pending.append(node)
                if isinstance(node, SetDirective):
                    by_set.add(node.variable)
                elif node.name.startswith("set_") and node.args:
                    other.add(node.args[0].lstrip("$").lower())
                elif node.provide_variables and not isinstance(node, RootDirective):
                    try:
                        other.update(str(variable.name).lower() for variable in node.variables)
                    except PARSE_ERRORS:
                        continue
        return by_set, other

    def _origin_map_decides(self, block, enters):
        """`if ($flag)`, `=` or `!=` where `$flag` is a map of $http_origin whose `default` enters the block,
        or skips it when `enters` is False, and whose regex keys with the opposite outcome pass the checks."""
        name = bare_variable_name(block.variable)
        if block.operand not in (None, "=", "!=") or name in self._set_names:
            return False

        def for_untrusted(value):
            return "$" not in value and block.enters(value.strip("\"'")) is enters

        for mb in self._root.find_recursive("map"):
            if not isinstance(mb, MapBlock) or mb.variable != name or not self._is_origin_reflection(mb.source):
                continue
            entries = mb.entries
            if not for_untrusted(next((md.dest_val for md in entries if md.src_val == "default"), "")):
                return False
            for md in entries:
                if not md.is_regex or for_untrusted(md.dest_val):
                    continue
                if not self._is_allowlist(md.regex.source, md.regex.case_sensitive):
                    return False
            return True
        return False

    @staticmethod
    def _header_directives(directives, header):
        """(directive, value) for every header directive among `directives` that sets or clears `header`."""
        for node in directives:
            if not isinstance(node, (AddHeaderDirective, MoreSetHeadersDirective, MoreClearHeadersDirective)):
                continue
            wildcard = isinstance(node, MoreClearHeadersDirective)
            for name, value in node.headers.items():
                name = name.strip().lower()
                if name == header or (wildcard and name.endswith("*") and header.startswith(name[:-1])):
                    yield node, value

    def _replaced(self, location, until=None):
        """Variables that a `set` of `location` always replaces, before `until` or anything that can end
        the rewrite phase, with a value that does not depend on the old one."""
        names = set()
        for child in location.children:
            if child is until or any(map(self._ends_rewrite, self._steps(child))):
                break
            if isinstance(child, SetDirective) and child.variable not in (
                match[1].strip("{}").lower() for match in EXTRACT_RE.finditer(child.value)
            ):
                names.add(child.variable)
        return names

    def _sets_in_scope(self, root, node):
        """`set` directives that can run for a request the header directive `node` applies to.

        Inside a location: the location chain and the enclosing server, flattened
        through `if` blocks, and those of the server's other locations, whose values
        an internal redirect keeps, unless the location replaces the variable.
        At server level: every `set` in that server, since the header is inherited
        into its locations. Above that: the whole configuration.
        """
        chain = []
        server = None
        for block in node.parents:
            chain.append(block)
            if block.name == "server":
                server = block
                break
        if server is None:
            scope = root.find_recursive("set")
        elif any(block.name == "location" for block in chain):
            replaced = self._replaced(next(block for block in chain if block.name == "location"))
            scope = [sd for block in chain for sd in block.find("set", flat=True)]
            scope += [sd for sd in server.find_recursive("set") if getattr(sd, "variable", None) not in replaced]
        else:
            scope = server.find_recursive("set")
        return list({id(sd): sd for sd in scope if isinstance(sd, SetDirective)}.values())

    @staticmethod
    def _source_variables(mb):
        return {match.group(1).strip("{}").lower() for match in EXTRACT_RE.finditer(mb.source)}

    @staticmethod
    def _origin_copies(root):
        """`http_origin` plus the variables whose every `set` copies it, directly or through such a copy."""
        values = {}
        for sd in root.find_recursive("set"):
            if isinstance(sd, SetDirective):
                values.setdefault(sd.variable, set()).add(bare_variable_name(sd.value))
        copies = {"http_origin"}
        while True:
            found = {name for name, assigned in values.items() if name not in copies and assigned <= copies}
            if not found:
                return copies
            copies |= found

    @staticmethod
    def _matches_empty(pattern, case_sensitive):
        try:
            candidates = Regexp(pattern, case_sensitive=case_sensitive).generate("`", anchored=True, max_repeat=5)
            return any(candidate.lstrip("^").rstrip("$") == "" for candidate in candidates)
        except (*PARSE_ERRORS, RegexpTooComplex):
            return False

    @staticmethod
    def _selected_entry(mb, key):
        """The entry of `mb` that a literal `key` selects: the matching literal key, else `default`."""
        literal = {md.src_val.lower(): md for md in mb.entries if not md.is_regex}
        return literal.get(key.lower(), literal.get("default"))

    def _origin_assignments(self, root, sets, name, header_variable):
        """Unguarded `set $name ...` directives, `default` entries of maps keyed on $http_origin,
        the entry an untrusted Origin selects in a map keyed on such a map's variable, and
        every entry of maps keyed on variables unrelated to the Origin."""
        for sd in sets:
            if sd.variable != name or self._has_origin_allowlist(sd):
                continue
            if name == header_variable and self._cleared_for_untrusted(sd):
                continue
            yield sd, sd.value
        maps = [mb for mb in root.find_recursive("map") if isinstance(mb, MapBlock)]
        copies = self._origin_copies(root)
        origin_keyed = {mb.variable: mb for mb in maps if self._source_variables(mb) & copies}
        for mb in maps:
            if mb.variable != name:
                continue
            sources = self._source_variables(mb)
            flag = origin_keyed.get(bare_variable_name(mb.source))
            if flag is not None:
                untrusted = next((md.dest_val for md in flag.entries if md.src_val == "default"), "")
                md = self._selected_entry(mb, untrusted)
                if md is not None:
                    yield md, md.dest_val
                continue
            if sources & origin_keyed.keys():
                continue
            keyed_on_origin = bool(sources & copies)
            for md in mb.entries:
                # A literal key (`https://trusted.example $http_origin;`) is an
                # exact-match allowlist, so only `default` reflects unconditionally.
                if keyed_on_origin and (md.is_regex or md.src_val != "default"):
                    continue
                if not md.is_regex and md.src_val != "default" and bare_variable_name(md.dest_val) in sources:
                    continue
                yield md, md.dest_val

    def post_audit(self, root):
        """Analyze CORS allowlists: map/set $http_origin -> $var; add_header Access-Control-Allow-Origin $var"""
        self._root = root
        self._set_names, self._other_names = self._assigned_names(root)
        cors_variables = set()
        headers = root.find_recursive("add_header") + root.find_recursive("more_set_headers")
        for node, value in self._header_directives(headers, "access-control-allow-origin"):
            value = value.strip().strip("\"'")
            dest_var = bare_variable_name(value)
            cors_variables.add(dest_var)
            if self._has_origin_allowlist(node):
                continue
            if not value.startswith("$"):
                continue

            # add_header Access-Control-Allow-Origin $http_origin; -> reflects every origin
            if self._is_origin_reflection(value):
                self._report_reflection(node)
                continue

            if dest_var is None:
                continue

            # set $var $http_origin; add_header ... $var; -> indirect reflection,
            # followed through chains of bare-variable set/map-default hops
            sets = self._sets_in_scope(root, node)
            for hops, assigned in resolve_variable_chain(
                dest_var, lambda name: self._origin_assignments(root, sets, name, dest_var)
            ):
                cors_variables.add(bare_variable_name(assigned))
                if self._is_origin_reflection(assigned.strip().strip("\"'")):
                    self._report_reflection(node, reversed(hops))

            # Find map blocks that populate this variable from $http_origin
            for mb in root.find_recursive("map"):
                if not isinstance(mb, MapBlock):
                    continue
                if getattr(mb, "variable", None) != dest_var:
                    continue
                if not self._is_origin_reflection(mb.source):
                    continue

                # Iterate map entries (including those in includes)
                for md in mb.gather_map_directives(mb.children):
                    if not isinstance(md, MapDirective) or not md.is_regex:
                        continue
                    # Empty or fixed outputs do not reflect the matching origin.
                    if "$" not in (md.dest_val or ""):
                        continue
                    src = md.src_val or ""
                    # Determine case sensitivity and pattern
                    if src.startswith("~*"):
                        pattern = src[2:]
                        cs = False
                    elif src.startswith("~"):
                        pattern = src[1:]
                        cs = True
                    else:
                        continue
                    # Analyze as origin regex
                    self._analyze_and_report(pattern, cs, "origin", [md, node])

        for mb in root.find_recursive("map"):
            if not isinstance(mb, MapBlock) or mb.variable in cors_variables:
                continue
            if not self._is_origin_reflection(mb.source):
                continue
            for md in mb.gather_map_directives(mb.children):
                if not isinstance(md, MapDirective) or not md.is_regex:
                    continue
                if re.search(r"\$[1-9]", md.dest_val or "") or self._matches_empty(
                    md.regex.source, md.regex.case_sensitive
                ):
                    continue
                self._analyze_and_report(md.regex.source, md.regex.case_sensitive, "origin", [md])
