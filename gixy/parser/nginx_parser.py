import fnmatch
import glob
import logging
import os
import re
import stat
import traceback

from gixy.core.diagnostics import Diagnostic
from gixy.core.exceptions import InvalidConfiguration, MalformedDirective, UnreadableFile
from gixy.directives import block, directive
from gixy.parser import raw_parser
from gixy.parser.raw_parser import ParseException
from gixy.utils.text import to_native

LOG = logging.getLogger(__name__)

# Block names nginx also accepts as a simple directive in some other context:
# `server host:port;` inside `upstream`, and `include` everywhere.
BLOCK_NAMES_VALID_AS_DIRECTIVES = frozenset({"server", "include"})

DUMP_FILE_HEADER = re.compile(r"^# configuration file (.+):\s*$")
NGINX_STATUS_LINE = re.compile(rb"^(nginx: |\d{4}/\d\d/\d\d \d\d:\d\d:\d\d \[\w+\] )")


def _without_nginx_t_status(path):
    """Return the file with the status and log lines that `nginx -T 2>&1`
    prints before its dump blanked out, or None if there are none."""
    try:
        with open(path, "rb") as f:
            if not NGINX_STATUS_LINE.match(f.readline()):
                return None
            f.seek(0)
            lines = f.read().split(b"\n")
    except OSError:
        return None
    for number, line in enumerate(lines):
        if not NGINX_STATUS_LINE.match(line) and line.strip():
            break
    else:
        return None
    if not DUMP_FILE_HEADER.match(lines[number].decode("utf-8", "replace")):
        return None
    return b"\n".join([b""] * number + lines[number:])


def _dump_location(path, line):
    """Map a line of an `nginx -T` dump to (dumped file, line within it)."""
    location = None
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for number, text in enumerate(f, 1):
                if number >= line:
                    break
                header = DUMP_FILE_HEADER.match(text)
                if header:
                    location = (header.group(1), number)
    except OSError:
        return None
    return (location[0], line - location[1]) if location else None


def _check_regular_file(path):
    """Raise UnreadableFile unless `path` is a regular file, so that a FIFO,
    device or socket is never opened (reading one could block forever)."""
    try:
        mode = os.stat(path).st_mode
    except OSError as e:
        raise UnreadableFile("Cannot read {0}: {1}.".format(path, e.strerror)) from e
    if not stat.S_ISREG(mode):
        raise UnreadableFile("Cannot read {0}: not a regular file.".format(path))


SKIP_COMMENT_RE = re.compile(r"gixy:\s*skip=([\w,\s]+)")


def _skips(comment):
    """Plugin names in a `# gixy: skip=name[,name]` comment."""
    match = SKIP_COMMENT_RE.match(comment.get("text", ""))
    return set(re.findall(r"\w+", match[1])) if match else set()


class NginxParser(object):
    def __init__(self, cwd="", allow_includes=True):
        self.cwd = cwd
        self.configs = {}
        self.is_dump = False
        self.allow_includes = allow_includes
        self.directives = {}
        self.parser = raw_parser.RawParser()
        self._init_directives()
        self._path_stack = None
        self._active_includes = set()
        # Diagnostic records for directives that could not be constructed:
        # malformed input, or an unexpected internal error. Consumed via
        # Manager.errors / the CLI.
        self.malformed = []

    def parse_file(self, path, root=None, display_path=None):
        """Parse an nginx configuration file from disk.

        Args:
            path (str): Filesystem path to the nginx config to parse.
            root (Optional[block.Root]): Existing AST root to append into. If None, a new root is created.
            display_path (Optional[str]): Path to attribute to parsed nodes (used for stdin/tempfile attribution).

        Returns:
            block.Root: Parsed configuration tree.

        Raises:
            InvalidConfiguration: When parsing fails.
        """
        real_path = display_path if display_path else path
        LOG.debug("Parse file: {0}".format(real_path))
        root = self._ensure_root(root)
        try:
            open(path, "rb").close()
        except OSError as e:
            raise UnreadableFile("Cannot read {0}: {1}.".format(real_path, e.strerror)) from e
        without_status = _without_nginx_t_status(path)
        if without_status is not None:
            return self.parse_string(without_status, root=root, path_info=real_path)
        try:
            parsed = self.parser.parse_path(path)
        except ParseException as e:
            # Preserve the underlying parser message and line info.
            base_msg = (
                getattr(e, "msg", None) or str(e) or "Failed to parse nginx config"
            )
            # Strip line number from error message (errors are not standardized)
            base_msg = re.sub(r":\d+$", "", base_msg)
            base_msg = re.sub(r":\d+$", "", base_msg)
            base_msg = re.sub(
                r"^(\s*)(\S)",
                lambda m: m.group(1) + m.group(2).upper(),
                base_msg,
                count=1,
            )

            # Add line number back to error message
            line = f" (line:{e.line})"
            error_msg = "{msg}{line}.".format(msg=base_msg, line=line)

            escaped_path = re.escape(path)
            ends_with_in_path_line = re.search(
                rf"in {escaped_path} \(line:\d+\)\.$", error_msg
            )
            if ends_with_in_path_line:
                error_msg = re.sub(
                    rf"in {escaped_path} \(line:(\d+)\)\.$",
                    rf"in {real_path} (line:\1).",
                    error_msg,
                )
            if not ends_with_in_path_line:
                error_msg = "{msg} in {filename}{line}.".format(
                    msg=base_msg, filename=real_path, line=line
                )

            dumped = _dump_location(path, e.line)
            if dumped:
                error_msg = re.sub(
                    rf"in {re.escape(real_path)} \(line:\d+\)\.$",
                    lambda m: "in {0} (line:{1}).".format(*dumped),
                    error_msg,
                )

            LOG.error("{error}".format(error=error_msg))
            raise InvalidConfiguration(error_msg) from e

        current_path = display_path if display_path else path
        return self._build_tree_from_parsed(parsed, root, current_path)

    def parse_string(self, content, root=None, path_info=None):
        """Parse nginx configuration provided as a string/bytes, through the
        same file-based path as parse_file.

        Args:
            content (Union[str, bytes]): Nginx configuration text to parse.
            root (Optional[block.Root]): Existing AST root to append into. If None, a new root is created.
            path_info (Optional[str]): Path to attribute to parsed nodes (e.g., "<stdin>").

        Returns:
            block.Root: Parsed configuration tree.

        Raises:
            InvalidConfiguration: When parsing fails.
        """
        root = self._ensure_root(root)
        data = (
            content
            if isinstance(content, (bytes, bytearray))
            else content.encode("utf-8")
        )
        with raw_parser.config_path(data) as tmp_filename:
            return self.parse_file(tmp_filename, root=root, display_path=path_info)

    # Backward-compatible alias (deprecated). Prefer parse_string.
    def parse(self, content, root=None, path_info=None):
        return self.parse_string(content, root=root, path_info=path_info)

    def _ensure_root(self, root):
        """Return provided root or create a new one.

        Args:
            root (Optional[block.Root]): Existing root node or None.

        Returns:
            block.Root: Root node.
        """
        return root if root else block.Root()

    def _build_tree_from_parsed(self, parsed_block, root, current_path):
        """Finalize parsed data into the directive tree.

        Handles nginx -T dumps, manages current file attribution, and
        appends parsed directives into the provided root.

        Args:
            parsed_block (list): Parsed representation from RawParser.
            root (block.Root): Root node to append into.
            current_path (str): Current file path used for attribution.

        Returns:
            block.Root: The root containing parsed directives.
        """
        # Handle nginx -T dump format if detected (multi-file with file delimiters)
        if (
            len(parsed_block)
            and isinstance(parsed_block[0], dict)
            and parsed_block[0].get("kind") == "file_delimiter"
        ):
            LOG.debug("Switched to parse nginx configuration dump.")
            root_filename = self._prepare_dump(parsed_block)
            self.is_dump = True
            self.cwd = os.path.dirname(root_filename)
            parsed_block = self.configs[root_filename]
            current_path = root_filename

        # Parse into the provided root/parent context and keep attribution
        old_stack = self._path_stack
        self._path_stack = current_path
        self.parse_block(parsed_block, root)
        self._path_stack = old_stack
        return root

    def parse_block(self, parsed_block, parent):
        pending, previous = set(), None
        for node in parsed_block:
            if not isinstance(node, dict):
                continue
            parsed_type = node.get("kind")
            if parsed_type is None:
                continue
            if parsed_type == "comment":
                pending = pending | _skips(node)
                continue
            if parsed_type == "inline_comment":
                if previous is not None:
                    previous.skips = previous.skips | _skips(node)
                continue
            skips, pending, previous = pending, set(), None

            if parsed_type == "unexpected":
                message = 'Unexpected "{0}".'.format(node["text"])
                self._record_malformed(None, node.get("line"), InvalidConfiguration(message))
                continue

            if parsed_type == "include":
                # include is handled specially (before the generic construction
                # path below), so guard its argument access here too.
                path_info = self.path_info
                try:
                    self._resolve_include(node["args"], parent)
                except InvalidConfiguration as e:
                    self._record_malformed("include", node.get("line"), e)
                except IndexError as e:
                    # `include;` with no path is malformed input, not a crash.
                    self._record_malformed("include", node.get("line"), e)
                finally:
                    self._path_stack = path_info

                continue

            parsed_name = node.get("name")
            parsed_line = node.get("line")
            if parsed_type == "block":
                parsed_args = [node.get("args", []), node.get("children", [])]
            elif parsed_type == "directive":
                parsed_args = node.get("args", [])
            elif parsed_type == "hash_value":
                parsed_args = node.get("args", [])
            else:
                # unknown or file_delimiter should not be here
                continue

            if (
                parent.name in ["map", "geo"] and parsed_type == "directive"
            ):  # Hack because included maps are treated as directives (bleh)
                if isinstance(parsed_args, list) and len(parsed_args) > 1:
                    parent_args = getattr(parent, "args", []) or []
                    hdr = "{} {}".format(parent.name, " ".join(parent_args)).strip()
                    error_msg = (
                        "Invalid {} entry with {} parameters: {} {{ {} {}; }};".format(
                            parent.name,
                            len(parsed_args),
                            hdr,
                            parsed_name,
                            " ".join(parsed_args),
                        )
                    )
                    LOG.warn(
                        'Failed to parse "{path_info}": {error}'.format(
                            path_info=self.path_info, error=error_msg
                        )
                    )
                    continue
                parsed_type = "hash_value"

            try:
                directive_inst = self.directive_factory(
                    parsed_type, parsed_name, parsed_args
                )
            except (InvalidConfiguration, IndexError) as e:
                # A directive whose construction fails — typically because a
                # required positional argument is missing (IndexError), or a
                # block whose header is malformed — is invalid nginx, not a bug
                # in Gixy-Next. Skip it and record it so the CLI can report a
                # clear message with a distinct exit code instead of crashing
                # with a traceback.
                self._record_malformed(parsed_name, parsed_line, e)
                continue
            except Exception as e:
                # Any other failure constructing a directive is unexpected and
                # likely a bug in Gixy-Next; record it (with a traceback) so it
                # is reported rather than silently masked, and keep going.
                self._record_internal(parsed_name, parsed_line, e)
                continue
            if directive_inst:
                # RawParser emits 'raw' for *_lua_block
                if parsed_type == "block" and node.get("raw") is not None:
                    try:
                        setattr(directive_inst, "raw", node.get("raw"))
                    except Exception:
                        pass
                # Set line number and file path
                directive_inst.line = parsed_line
                directive_inst.file = self.path_info
                directive_inst.skips = skips
                previous = directive_inst
                parent.append(directive_inst)

    def _record_malformed(self, name, line, exc):
        """Record a directive skipped because it is malformed input."""
        if isinstance(exc, MalformedDirective):
            message = str(exc)
        elif isinstance(exc, IndexError):
            message = "Directive '{0}' is missing one or more required arguments.".format(
                name
            )
        else:
            message = str(exc) or type(exc).__name__
        self.malformed.append(
            Diagnostic(
                "malformed", getattr(exc, "phase", "parse"), message,
                directive=name, line=line, file=self.path_info,
            )
        )

    def _record_internal(self, name, line, exc):
        """Record a directive skipped due to an unexpected construction error."""
        self.malformed.append(
            Diagnostic(
                "internal", "parse", "{0}: {1}".format(type(exc).__name__, exc),
                directive=name, line=line, file=self.path_info,
                traceback=traceback.format_exc(),
            )
        )

    def directive_factory(self, parsed_type, parsed_name, parsed_args):
        klass = self._get_directive_class(parsed_type, parsed_name)
        if not klass:
            return None

        if klass.is_block:
            args = [to_native(v) for v in parsed_args[0]]
            children = parsed_args[1]

            inst = klass(parsed_name, args)
            self.parse_block(children, inst)
            return inst
        else:
            args = [to_native(v) for v in parsed_args]
            return klass(parsed_name, args)

    def _get_directive_class(self, parsed_type, parsed_name):
        # A name used with the wrong shape is invalid config. Rejecting it here
        # keeps plugins from receiving a directive whose shape contradicts its
        # name, which would otherwise surface as an internal error.
        if (
            parsed_type == "directive"
            and parsed_name in self.directives["block"]
            and parsed_name not in BLOCK_NAMES_VALID_AS_DIRECTIVES
        ):
            raise MalformedDirective(
                "'{0}' is a block and cannot be used as a simple directive.".format(
                    parsed_name
                )
            )
        if (
            parsed_type == "block"
            and parsed_name in self.directives["directive"]
            and parsed_name not in self.directives["block"]
        ):
            raise MalformedDirective(
                "'{0}' is a simple directive and cannot be used as a block.".format(
                    parsed_name
                )
            )

        if (
            parsed_type in self.directives
            and parsed_name in self.directives[parsed_type]
        ):
            return self.directives[parsed_type][parsed_name]
        elif parsed_type == "block":
            return block.Block
        elif parsed_type == "directive":
            return directive.Directive
        elif parsed_type == "hash_value":
            return directive.MapDirective
        elif parsed_type == "unparsed_block":
            LOG.warning(
                "Skip unparseable block '%s' from '%s'", parsed_name, self.path_info
            )
            return None
        else:
            return None

    def _init_directives(self):
        self.directives["block"] = block.get_overrides()
        self.directives["directive"] = directive.get_overrides()

    def _resolve_include(self, args, parent):
        pattern = args[0]
        #  TODO(buglloc): maybe file providers?
        if self.is_dump:
            return self._resolve_dump_include(pattern=pattern, parent=parent)
        if not self.allow_includes:
            LOG.debug("Includes are disallowed, skip: {0}".format(pattern))
            return

        return self._resolve_file_include(pattern=pattern, parent=parent)

    def _resolve_file_include(self, pattern, parent):
        path = os.path.join(self.cwd, pattern)
        exists = False
        for file_path in sorted(glob.iglob(path)):
            exists = True
            # Skip includes already on the active parse stack: a self / mutual
            # / transitive include cycle would otherwise recurse forever or
            # duplicate the cycle's directives many times over.
            canonical = os.path.realpath(file_path)
            if canonical in self._active_includes:
                LOG.warning("Skipping circular include: %s", file_path)
                continue
            self._active_includes.add(canonical)
            try:
                _check_regular_file(file_path)
                # parse the include into current context
                self.parse_file(file_path, parent)
            except InvalidConfiguration as e:
                self.malformed.append(Diagnostic(
                    "malformed", e.phase, str(e), file=file_path,
                ))
            finally:
                self._active_includes.discard(canonical)

        if not exists:
            # Align behavior with nginx: unmatched glob patterns are not warnings
            if glob.has_magic(path):
                LOG.debug(
                    "Include pattern '%s' matched no files from '%s'",
                    path,
                    self.path_info,
                )
            else:
                LOG.warning("File not found: '%s'", path)

    def _resolve_dump_include(self, pattern, parent):
        path = os.path.join(self.cwd, pattern)
        found = False
        for file_path, parsed in self.configs.items():
            if not fnmatch.fnmatch(file_path, path):
                continue
            found = True
            if file_path in self._active_includes:
                LOG.warning("Skipping circular include: %s", file_path)
                continue

            # Flatten includes by parsing into the current parent context.
            # We only switch the path stack for correct file attribution but keep
            # cwd unchanged (prefix-based) so relative includes inside dumps
            # resolve as they commonly do in nginx deployments.
            # This intentionally diverges from commit 0ef30ce (which switches cwd
            # to the included file directory) to avoid mis-resolving patterns like
            # sites/default.conf including conf.d/listen -> /etc/nginx/conf.d/listen.
            old_stack = self._path_stack
            self._path_stack = file_path

            self._active_includes.add(file_path)
            try:
                self.parse_block(parsed, parent)
            finally:
                self._active_includes.discard(file_path)

            self._path_stack = old_stack

        if not found:
            # Align behavior with nginx: unmatched glob patterns are not warnings
            if glob.has_magic(path):
                LOG.debug("Include pattern matched no files: {0}".format(path))
            else:
                LOG.warning("File not found: {0}".format(path))

    def _prepare_dump(self, parsed_block):
        def relative_lines(node, offset):
            if node.get("line") is not None:
                node["line"] -= offset
            for child in node.get("children", []):
                relative_lines(child, offset)

        filename = ""
        root_filename = ""
        offset = 0
        for node in parsed_block:
            if isinstance(node, dict) and node.get("kind") == "file_delimiter":
                if not filename:
                    root_filename = node.get("file")
                filename = node.get("file")
                # Synthetic delimiters already have file-relative lines.
                offset = node.get("line") or 0
                self.configs[filename] = []
                continue
            relative_lines(node, offset)
            self.configs[filename].append(node)
        return root_filename

    @property
    def path_info(self):
        """Current file being parsed, or None."""
        return self._path_stack if self._path_stack else None
