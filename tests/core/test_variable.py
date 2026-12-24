import pytest

from gixy.core import builtin_variables as builtins
from gixy.core.context import get_context, purge_context, push_context
from gixy.core.regexp import Regexp
from gixy.core.variable import Variable, subject_boundary
from gixy.directives.block import Root
from gixy.parser.nginx_parser import NginxParser


def setup_function():
    push_context(Root())
    builtins.clear_custom_variables()


def teardown_function():
    purge_context()
    builtins.clear_custom_variables()


def test_literal():
    var = Variable(name='simple', value='$uri', have_script=False)
    assert not var.depends
    assert not var.regexp
    assert var.value == '$uri'

    assert not var.can_startswith('$')
    assert not var.can_contain('i')
    assert var.must_contain('$')
    assert var.must_contain('u')
    assert not var.must_contain('a')
    assert var.must_startswith('$')
    assert not var.must_startswith('u')


def test_regexp():
    var = Variable(name='simple', value=Regexp('^/.*'))
    assert not var.depends
    assert var.regexp

    assert var.can_startswith('/')
    assert not var.can_startswith('a')
    assert var.can_contain('a')
    assert not var.can_contain('\n')
    assert var.must_contain('/')
    assert not var.must_contain('a')
    assert var.must_startswith('/')
    assert not var.must_startswith('a')


def test_script():
    get_context().add_var('foo', Variable(name='foo', value=Regexp('.*')))
    var = Variable(name='simple', value='/$foo')
    assert var.depends
    assert not var.regexp

    assert not var.can_startswith('/')
    assert not var.can_startswith('a')
    assert var.can_contain('/')
    assert var.can_contain('a')
    assert not var.can_contain('\n')
    assert var.must_contain('/')
    assert not var.must_contain('a')
    assert var.must_startswith('/')
    assert not var.must_startswith('a')


@pytest.mark.parametrize("reverse", [False, True])
def test_conditional_values_keep_possible_and_required_characters_distinct(reverse):
    options = [
        Variable("path", value=Regexp(r"/[\s\S]*", strict=True)),
        Variable("path", value="safe", have_script=False),
    ]
    if reverse:
        options.reverse()
    var = Variable("path", alternatives=options)
    assert var.can_contain("\n")
    assert var.can_startswith("/")
    assert not var.must_contain("/")
    assert not var.must_startswith("/")

    get_context().add_var("path", var)
    copied = Variable("copied", value="prefix:$path")
    assert copied.can_contain("\n")
    assert copied.must_startswith("p")
    assert not copied.must_contain("/")


def test_conditional_values_retain_common_requirements():
    var = Variable("path", alternatives=[
        Variable("path", value=Regexp(r"/[\s\S]*", strict=True)),
        Variable("path", value="/safe", have_script=False),
    ])
    assert var.must_contain("/")
    assert var.must_startswith("/")


def test_conditional_values_are_flattened_once():
    first = Variable("path", value="a", have_script=False)
    second = Variable("path", value="b", have_script=False)
    nested = Variable("path", alternatives=(first, second))
    var = Variable("path", alternatives=(first, nested))
    assert var.options == [first, second]
    assert first.options == [first]


def test_copied_conditional_values_keep_their_options():
    first = Variable("path", value="a", have_script=False)
    second = Variable("path", value="b", have_script=False)
    get_context().add_var("path", Variable("path", alternatives=(first, second)))
    assert Variable("copy", value="$path").options == [first, second]
    assert len(Variable("joined", value="x$path").options) == 1


def test_unassigned_stand_in_is_not_an_option():
    assigned = Variable("backend", value="10.0.0.2", have_script=False)
    var = Variable("backend", alternatives=(builtins.fake_var("backend"), assigned))
    assert var.options == [assigned]


def test_depends_on_walks_chained_conditional_assignments_once():
    var = Variable("value", value="$arg_a")
    for i in range(64):
        get_context().add_var("value", var)
        var = Variable("value", alternatives=(var, Variable("value", value="${value}%d" % i)))
    assert var.depends_on({"arg_a"})
    assert not var.depends_on({"host"})


def test_regexp_boundary():
    var = Variable(name='simple', value=Regexp('.*'), boundary=Regexp('/[a-z]', strict=True))
    assert not var.depends
    assert var.regexp

    assert not var.can_startswith('/')
    assert var.can_startswith('a')
    assert not var.can_contain('/')
    assert var.can_contain('a')
    assert not var.can_contain('0')
    assert not var.can_contain('\n')
    assert not var.must_contain('/')
    assert not var.must_contain('a')
    assert not var.must_startswith('/')
    assert not var.must_startswith('a')


def test_subject_boundary():
    assert not subject_boundary('$http_origin').can_contain('\n')
    assert subject_boundary('$uri').can_contain('\n')
    assert not subject_boundary('$host').can_contain('/')
    assert subject_boundary('$uri$args') is None
    assert subject_boundary('$unknown') is None
    get_context().add_var('copy', Variable(name='copy', value='$http_origin'))
    assert not subject_boundary('$copy').can_contain('\n')
    get_context().add_var('opaque', Variable(name='opaque', have_script=False))
    get_context().add_var('partial', Variable(name='partial', value='$http_origin$opaque'))
    assert subject_boundary('$opaque') is None
    assert subject_boundary('$partial') is None
    purge_context()
    assert subject_boundary('$uri') is None


def test_script_boundary():
    get_context().add_var('foo', Variable(name='foo', value=Regexp('.*'), boundary=Regexp('[a-z]', strict=True)))
    var = Variable(name='simple', value='/$foo', boundary=Regexp('[/a-z0-9]', strict=True))
    assert var.depends
    assert not var.regexp

    assert not var.can_startswith('/')
    assert not var.can_startswith('a')
    assert not var.can_contain('/')
    assert var.can_contain('a')
    assert not var.can_contain('\n')
    assert not var.can_contain('0')
    assert var.must_contain('/')
    assert not var.must_contain('a')
    assert var.must_startswith('/')
    assert not var.must_startswith('a')


def test_cookie_value_is_client_controlled_without_line_breaks():
    var = builtins.builtin_var("cookie_backend")
    assert var.can_contain(".")
    assert var.can_contain("/")
    assert not var.must_contain("/")
    assert not var.can_contain(";")
    assert not var.can_contain("\r")
    assert not var.can_contain("\n")


def test_request_body_is_raw_client_input():
    var = builtins.builtin_var("request_body")
    assert var.can_contain("\n")
    assert var.can_contain("\r")
    assert var.can_contain(".")
    assert not var.must_contain("/")


def test_remote_user_is_decoded_client_input_up_to_the_colon():
    var = builtins.builtin_var("remote_user")
    assert var.can_contain("\n")
    assert var.can_contain("\r")
    assert var.can_contain(".")
    assert not var.can_contain(":")


@pytest.mark.parametrize("name,tab", [("request", False), ("content_type", True), ("http_x_custom", True)])
def test_request_line_and_header_values_are_client_input_without_line_breaks(name, tab):
    var = builtins.builtin_var(name)
    assert var.can_contain(".")
    assert var.can_contain(" ")
    assert var.can_contain("\t") is tab
    assert not var.can_contain("\r")
    assert not var.can_contain("\n")


@pytest.mark.parametrize("name", ["host", "http_host"])
def test_host_is_a_host_without_slash_or_controls(name):
    var = builtins.builtin_var(name)
    for char in ".:[]%A?@\\":
        assert var.can_contain(char)
    for char in "/ \t\r\n":
        assert not var.can_contain(char)


def test_ssl_server_name_is_the_raw_sni():
    var = builtins.builtin_var("ssl_server_name")
    assert var.can_contain(".")
    assert var.can_contain("/")
    assert var.can_contain("\r")
    assert var.can_contain("\n")


_URI_DERIVED = ["uri", "document_uri", "request_filename", "fastcgi_script_name", "fastcgi_path_info"]


@pytest.mark.parametrize("name", _URI_DERIVED)
def test_decoded_uri_and_its_derivatives_keep_every_decoded_byte(name):
    var = builtins.builtin_var(name)
    assert var.can_contain(" ")
    assert var.can_contain("\t")
    assert var.can_contain("\r")
    assert var.can_contain("\n")
    assert var.can_contain("/")


def test_uri_still_starts_with_a_slash():
    assert builtins.builtin_var("uri").must_startswith("/")


def test_proxy_add_x_forwarded_for_is_a_header_value():
    var = builtins.builtin_var("proxy_add_x_forwarded_for")
    assert var.can_contain(".")
    assert var.can_contain(" ")
    assert not var.can_contain("\n")


def test_request_method_is_a_restricted_token():
    var = builtins.builtin_var("request_method")
    assert var.can_contain("-")
    assert var.can_contain("_")
    assert not var.can_contain(".")
    assert not var.can_contain("/")
    assert not var.can_contain(" ")
    assert not var.can_contain("\n")


def test_custom_variable_dropin_literal_and_regex(tmp_path):
    # Create drop-in files
    d = tmp_path / "vars"
    d.mkdir()
    # Literal value
    (d / "nginx-module-foo.cfg").write_text("foo_host \"example.com\"\n")
    # Regex value with raw marker
    (d / "nginx-module-bar.cfg").write_text("foo_uri  r'/[^\\s]*',\n")

    builtins.load_custom_variables_from_dirs([str(d)])

    # foo_host is treated as non-user-controlled: cannot contain newline
    v1 = builtins.builtin_var("foo_host")
    assert v1 is not None
    assert not v1.can_contain("\n")
    assert v1.must_contain(".")

    # foo_uri is regex: must start with '/'; cannot contain newlines
    v2 = builtins.builtin_var("foo_uri")
    assert v2 is not None
    assert v2.must_startswith("/")
    assert not v2.can_contain("\n")
    assert not v2.must_contain(".")


def test_custom_variable_dropin_more_cases(tmp_path):
    builtins.clear_custom_variables()

    d = tmp_path / "vars"
    d.mkdir()

    # literal + regex metachar
    (d / "a.cfg").write_text('lit_plus "a+b"\n')      # literal
    (d / "b.cfg").write_text("rx_plus r'a+b'\n")      # regex

    # unquoted is regex (compat)
    (d / "c.cfg").write_text("compat_dot example.com\n")

    # empty and null, plus separators and trailing comma
    (d / "d.cfg").write_text('empty = ""\nnone: null,\n')

    builtins.load_custom_variables_from_dirs([str(d)])

    v = builtins.builtin_var("lit_plus")
    assert v is not None
    assert v.must_contain("+")          # literal plus required
    assert not v.can_contain("\n")

    v = builtins.builtin_var("rx_plus")
    assert v is not None
    assert v.must_contain("b")
    assert not v.must_contain("+")      # plus is not literal here (usually)

    v = builtins.builtin_var("compat_dot")
    assert v is not None
    assert not v.must_contain(".")      # '.' is wildcard in regex example.com

    v = builtins.builtin_var("empty")
    assert v is not None
    assert not v.can_contain("\n")      # depending on how Regexp("") behaves in your code,
                                        # you may need to assert it becomes "builtin" instead

    v = builtins.builtin_var("none")
    assert v is not None


@pytest.mark.parametrize(
    "name",
    [
        "http3",
        "connection_time",
        "request_port",
        "is_request_port",
        "limit_conn_status",
        "limit_req_status",
        "proxy_protocol_addr",
        "proxy_protocol_server_addr",
        "proxy_protocol_server_port",
        "proxy_protocol_tlv_authority",
        "realip_remote_addr",
        "sent_trailer_grpc_status",
        "upstream_trailer_grpc_status",
    ],
)
def test_modern_nginx_variables_recognized(name):
    assert builtins.is_builtin(name), f"{name!r} should be a recognized builtin"


def _variables(config):
    root = NginxParser(cwd='', allow_includes=False).parse_string(config)
    variables = []
    for directive in root.children:
        var = directive.variables[0]
        get_context().add_var(var.name, var)
        variables.append(var)
    return variables


def test_map_value_is_resolved_through_another_map():
    var = _variables('map $arg_x $a { default $b; } map $arg_y $b { default "/$arg_y"; }')[0]
    assert var.must_startswith('/')
    assert var.must_contain('/')
    assert var.can_contain('.')
    assert not var.can_startswith('.')


def test_map_value_shared_by_two_entries_is_resolved_for_both():
    var = _variables('map $arg_x $a { default $b; other $b; } map $arg_y $b { default "/$arg_y"; }')[0]
    assert var.must_startswith('/')
    assert var.must_contain('/')


@pytest.mark.parametrize("config", [
    'map $arg_x $a { default $a; }',
    'map $arg_x $a { default $b; } map $arg_y $b { default $a; }',
    'map $arg_x $a { default $s; } set $s $a;',
])
def test_cyclic_map_value_is_unknown(config):
    var = _variables(config)[0]
    assert var.can_contain('/')
    assert var.can_startswith('/')
    assert not var.must_contain('/')
    assert not var.must_startswith('/')
