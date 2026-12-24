import functools
import logging
import re

from gixy.core.context import get_context
from gixy.core.regexp import Regexp

LOG = logging.getLogger(__name__)
# See ngx_http_script_compile in http/ngx_http_script.c
EXTRACT_RE = re.compile(r"\$([1-9]|[a-z_][a-z0-9_]*|\{[a-z0-9_]+\})", re.IGNORECASE)
# See ngx_http_geo_module.c: parameters that configure the block instead of providing a value
GEO_PARAMETERS = frozenset(
    ("delete", "include", "proxy", "proxy_recursive", "ranges", "volatile")
)
_query_results = None


def memoize_query(on_cycle):
    """
    Memoize a query within its outermost call.

    One met again while being answered is a cycle worth `on_cycle`, and so is a chain too long to follow.
    """
    def decorator(method):
        @functools.wraps(method)
        def wrapper(*args):
            global _query_results
            if _query_results is None:
                _query_results = {}
                try:
                    return wrapper(*args)
                except RecursionError:
                    return on_cycle
                finally:
                    _query_results = None
            key = (method,) + args
            if key not in _query_results:
                _query_results[key] = on_cycle
                _query_results[key] = method(*args)
            return _query_results[key]

        return wrapper

    return decorator


def compile_script(script, ctx=None):
    """
    Compile Nginx script to list of variables.
    Example:
        compile_script('http://$foo:$bar') ->
            [Variable('http://'), Variable($foo), Variable(':', Variable($bar).

    :param str script: Nginx scrip.
    :return Variable[]: list of variable.
    """
    depends = []
    context = get_context()
    for i, var in enumerate(EXTRACT_RE.split(str(script))):
        if i % 2:
            # Variable
            var_val = var.strip("{}\x20").lower()
            var = context.get_var(var_val, ctx=ctx)
            if var:
                depends.append(var)
            else:
                LOG.info(
                    "Can't find variable '{0}' in script '{1}' inside block '{2}'.".format(
                        var_val, script, str(context.block).replace("\n", " ")
                    )
                )
        elif var:
            # Literal
            depends.append(Variable(name=None, value=var, have_script=False, ctx=ctx))
    return depends


def subject_boundary(script):
    """
    Model of the variable a regex in `script` is matched against, to bound its captures.

    :param str script: Nginx script, e.g. the subject of an `if` or a `map`.
    :return Regexp|Variable|None: the variable's regexp or the variable itself, None unless `script` is a
        single variable whose value is known.
    """
    try:
        compiled = compile_script(script)
    except IndexError:
        return None
    if len(compiled) != 1:
        return None
    return compiled[0].regexp or (compiled[0] if compiled[0].is_known else None)


def compile_hash_entry(var):
    """
    Compile a single entry of a map/geo block into the variables it may resolve to.

    :param Variable var: entry taken from the value of a MapBlock/GeoBlock variable.
    :return Variable[]|None: entry dependencies, None if the entry provides no value.
    """
    # nginx_name is compared instead of importing MapDirective/MapBlock/GeoBlock, circular import..
    provider = var.provider if isinstance(var, Variable) else None
    if not provider or provider.nginx_name != "map":
        return None

    block = provider.parent
    if not block or block.nginx_name not in ("map", "geo"):
        return None

    if block.nginx_name == "geo":
        # ngx_http_geo_module stores values verbatim, they are not nginx scripts
        return [Variable(name=None, value=provider.dest_val, have_script=False)]

    return compile_script(provider.dest_val, ctx=provider)


class Variable(object):
    def __init__(
        self,
        name,
        value=None,
        boundary=None,
        provider=None,
        have_script=True,
        ctx=None,
        alternatives=None,
    ):
        """
        Gixy Nginx variable class - parse and provide helpers to work with it.

        :param str|None name: variable name.
        :param str|Regexp value: variable value..
        :param Regexp|Variable boundary: variable boundary set.
        :param Directive provider: directive that provide variable (e.g. if, location, rewrite, etc.).
        :param bool have_script: may variable have nginx script or not (mostly used to indicate a string literal).
        :param str ctx: used for MapBlock/GeoBlock and MapDirective encapsulation
        :param tuple[Variable] alternatives: possible values after conditional assignments.
        """

        self.name = name
        self.value = value
        self.regexp = None
        self.depends = None
        self.boundary = boundary
        self.provider = provider
        self.final_value = value
        self.ctx = ctx
        self.alternatives = alternatives
        self.unresolved = value is None and not alternatives
        if isinstance(value, Regexp):
            self.regexp = value
        elif have_script and not alternatives:
            self.depends = compile_script(
                value, ctx
            )  # XXX: Do we want to append new_depends below?
            self.unresolved = len(self.depends) < sum(map(bool, EXTRACT_RE.split(str(value))))
            for iteration in range(
                10
            ):  # 10 is arbitrary, just avoid infinite loop (is it possible?)
                new_depends = compile_script(self.final_value, ctx)
                if len(new_depends) == 0:
                    break
                if any(isinstance(dep.value, list) or dep.alternatives for dep in new_depends):
                    # Hash values and conditional alternatives cannot be
                    # flattened into a single string.
                    self.depends = new_depends
                    self.final_value = self.value
                    break
                if len(new_depends) == 1 and self.final_value == new_depends[0].value:
                    break
                self.depends = new_depends
                all_vars = [str(i.value) for i in new_depends]
                self.final_value = "".join(all_vars)

    @memoize_query(on_cycle=True)
    def can_contain(self, char):
        """
        Checks if variable can contain the specified char.

        :param str char: character to test.
        :return: True if variable can contain the specified char, False otherwise.
        """

        # First of all check boundary set
        if self.boundary and not self.boundary.can_contain(char):
            return False

        # Then regexp
        if self.regexp:
            return self.regexp.can_contain(char, skip_literal=True)

        if self.alternatives:
            return any(var.can_contain(char) for var in self.alternatives)

        # Then dependencies
        if self.depends:
            return any(dep.can_contain(char) for dep in self.depends)

        # If the value is a list (hash block), check all dest_val values
        if isinstance(self.value, list):
            # Doesn't work for 'map $document_uri $v { ~*^[^\r\n]+$ $document_uri; }'
            # but nothing we can do about that.
            return any(dep.can_contain(char) for entry in self.value for dep in compile_hash_entry(entry) or ())

        # Otherwise user can't control value of this variable
        return False

    @memoize_query(on_cycle=True)
    def can_startswith(self, char):
        """
        Checks if variable can starts with the specified char.

        :param str char: character to test.
        :return: True if variable can starts with the specified char, False otherwise.
        """

        # First of all check boundary set
        if self.boundary and not self.boundary.can_contain(char):
            return False

        # Then regexp
        if self.regexp:
            return self.regexp.can_startswith(char)

        if self.alternatives:
            return any(var.can_startswith(char) for var in self.alternatives)

        # Then dependencies
        if self.depends:
            return self.depends[0].can_startswith(char)

        # If the value is a list (hash block), check all values
        if isinstance(self.value, list):
            return any(compiled[0].can_startswith(char) for compiled in map(compile_hash_entry, self.value) if compiled)

        # Otherwise user can't control value of this variable
        return False

    @memoize_query(on_cycle=False)
    def must_contain(self, char):
        """
        Checks if variable MUST contain the specified char.

        :param str char: character to test.
        :return: True if variable must contain the specified char, False otherwise.
        """

        if self.regexp:
            return self.regexp.must_contain(char)

        if self.alternatives:
            return all(var.must_contain(char) for var in self.alternatives)

        # Then dependencies
        if self.depends:
            return any(dep.must_contain(char) for dep in self.depends)

        # If the value is a list (hash block), check all values
        if isinstance(self.value, list):
            # Ensure that every map value must contain the char
            has_default = False
            for var in self.value:
                compiled_val = compile_hash_entry(var)
                if compiled_val is None:
                    continue

                if not any(dep.must_contain(char) for dep in compiled_val):
                    return False
                if var.provider.src_val == "default":
                    has_default = True

            return has_default

        # Otherwise checks literal
        return self.value and char in self.value

    @memoize_query(on_cycle=False)
    def must_startswith(self, char):
        """
        Checks if variable MUST starts with the specified char.

        :param str char: character to test.
        :return: True if variable must starts with the specified char.
        """

        if self.regexp:
            return self.regexp.must_startswith(char)

        if self.alternatives:
            return all(var.must_startswith(char) for var in self.alternatives)

        # Then dependencies
        if self.depends:
            return self.depends[0].must_startswith(char)

        # If the value is a list (hash block), check all values
        if isinstance(self.value, list):
            has_default = False
            for var in self.value:
                compiled_val = compile_hash_entry(var)
                if compiled_val is None:
                    continue

                if not compiled_val or not compiled_val[0].must_startswith(char):
                    return False
                if var.provider.src_val == "default":
                    has_default = True

            return has_default

        # Otherwise checks literal
        return self.value and self.value[0] == char

    @property
    def is_known(self):
        """
        Checks if every value the variable is built from can be traced.

        :return: False if one comes from a module Gixy-Next does not model or is not assigned in this scope.
        """
        pending, seen = [self], set()
        while pending:
            var = pending.pop()
            if var in seen or var.regexp:
                continue
            seen.add(var)
            if var.unresolved or (var.name and var.provider is None and var.value == var.name):
                return False
            if isinstance(var.value, list):
                pending.extend(dep for entry in var.value for dep in compile_hash_entry(entry) or ())
            else:
                pending.extend(var.depends or var.alternatives or ())
        return True

    @property
    def options(self):
        """
        Returns the values variable may take after conditional assignments.

        :return Variable[]: variables without alternatives, except stand-ins for variables not assigned yet.
        """
        result, seen = [], set()

        def collect(var):
            if var in seen:
                return
            seen.add(var)
            copied = var.depends[0] if var.depends and len(var.depends) == 1 else None
            alternatives = var.alternatives or (copied.alternatives if copied else None)
            if not alternatives and not (var.provider is None and var.value == var.name):
                result.append(var)
            for option in alternatives or ():
                collect(option)

        collect(self)
        return result

    @property
    def providers(self):
        """
        Returns list of variable provides.

        :return Directive[]: providers.
        """
        result, seen = [], set()

        def collect(var):
            if var in seen:
                return
            seen.add(var)
            if var.provider:
                result.append(var.provider)
            for dep in var.depends or var.alternatives or ():
                collect(dep)

        collect(self)
        return result

    def depends_on(self, names, seen=None):
        """
        Checks if the variable is one of `names` or is built from one, through `set`, `map` and `geo` values.

        :param collection names: variable names.
        :param set seen: variables already walked; one met again, by a cycle or another branch, adds nothing.
        :return: True if the variable can carry one of them.
        """
        if self.name in names:
            return True
        seen = set() if seen is None else seen
        if self in seen:
            return False
        seen.add(self)
        if isinstance(self.value, list):
            children = (dep for entry in self.value for dep in compile_hash_entry(entry) or ())
        else:
            children = self.depends or self.alternatives or ()
        return any(dep.depends_on(names, seen) for dep in children)
