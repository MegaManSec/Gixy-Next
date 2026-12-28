import io
from pathlib import Path

import pytest

from gixy.core.config import Config
from gixy.core.manager import Manager

FIXTURES = Path(__file__).parent / "simply" / "origins"


def _severities(config):
    with Manager(config=Config(plugins=["origins"])) as manager:
        manager.audit("/tmp/inline.conf", io.StringIO(config), is_stdin=True)
        return [issue.severity for plugin in manager.results for issue in plugin.issues]


def test_referrer_typo_is_low():
    config = 'http { server { if ($http_referrer !~ "^https://example\\.com/") { return 403; } } }'
    assert _severities(config) == ["LOW"]


@pytest.mark.parametrize("pattern,severities", [
    ("^(https://trusted\\.example)?$", []),
    ("^(https://trusted\\.example)?", ["HIGH", "LOW"]),
    ("^.*$", ["HIGH"]),
])
def test_only_an_anchored_pattern_may_match_an_empty_origin(pattern, severities):
    config = 'http { server { if ($http_origin !~ "%s") { return 403; } } }' % pattern
    assert _severities(config) == severities


@pytest.mark.parametrize("fixture,severity", [
    ("reflect_add_header.conf", "MEDIUM"),
    ("reflect_more_set_headers.conf", "MEDIUM"),
    ("reflect_set_chain.conf", "MEDIUM"),
    ("reflect_map_preflight.conf", "MEDIUM"),
    ("reflect_in_if_credentials_outside.conf", "MEDIUM"),
    ("reflect_server_credentials_not_inherited.conf", "MEDIUM"),
    ("reflect_credentials.conf", "HIGH"),
    ("reflect_more_set_headers_credentials.conf", "HIGH"),
    ("reflect_server_credentials_merged.conf", "HIGH"),
    ("reflect_server_more_credentials.conf", "HIGH"),
    ("reflect_server_credentials_below_merged.conf", "HIGH"),
    ("reflect_server_more_credentials_below.conf", "HIGH"),
    ("reflect_if_credentials_replaced.conf", "MEDIUM"),
    ("negative_guard_return_200.conf", "HIGH"),
    ("reflect_map_flag_default.conf", "HIGH"),
    ("reflect_more_credentials_overridden.conf", "MEDIUM"),
    ("reflect_more_credentials_cleared.conf", "MEDIUM"),
    ("reflect_more_credentials_reset.conf", "HIGH"),
    ("reflect_more_overridden_with_credentials.conf", "MEDIUM"),
])
def test_reflection_is_high_only_with_credentials(fixture, severity):
    assert _severities((FIXTURES / fixture).read_text()) == [severity]


@pytest.mark.parametrize("body,severity", [
    ('more_set_headers "Access-Control-Allow-Credentials: false";', "MEDIUM"),
    ('more_set_headers "Access-Control-Allow-Credentials";', "MEDIUM"),
    ("more_clear_headers Access-Control-Allow-Credentials;", "MEDIUM"),
    ('more_clear_headers "Access-Control-*";', "MEDIUM"),
    ('more_clear_headers "Access-Control-*" "Access-Control-Allow-Credentials: true";', "MEDIUM"),
    ('more_set_headers "Access-Control-Allow-Credentials: false" "Access-Control-Allow-Credentials: true";', "HIGH"),
    ('more_clear_headers Access-Control-Allow-Credentials; more_set_headers "Access-Control-Allow-Credentials: true";', "HIGH"),
    ('more_set_headers "Access-Control-Allow-Credentials: false"; add_header Access-Control-Allow-Credentials true;', "HIGH"),
])
def test_last_headers_more_command_for_credentials_decides(body, severity):
    config = (
        'http { more_set_headers "Access-Control-Allow-Credentials: true"; server { location / { %s'
        ' more_set_headers "Access-Control-Allow-Origin: $http_origin"; } } }' % body
    )
    assert _severities(config) == [severity]


@pytest.mark.parametrize("value,severity", [
    ("true", "HIGH"),
    ('"true"', "HIGH"),
    ("True", "MEDIUM"),
    ("false", "MEDIUM"),
])
def test_credentials_header_must_be_exactly_true(value, severity):
    config = (
        "http { server { add_header Access-Control-Allow-Origin $http_origin;"
        " add_header Access-Control-Allow-Credentials %s; } }" % value
    )
    assert _severities(config) == [severity]


UNTRUSTED = 'if ($http_origin !~ "^https://trusted\\.example$")'
TRUSTED = 'if ($http_origin ~ "^https://trusted\\.example$")'
REFLECT = "add_header Access-Control-Allow-Origin $http_origin always;"
COPY = "add_header Access-Control-Allow-Origin $cors always;"


@pytest.mark.parametrize("maps,body,severities", [
    # the clearing `if` can be skipped, or does not clear the header's variable
    ("", f'set $cors $http_origin; if ($request_method = OPTIONS) {{ {COPY} return 204; }}'
         f' {UNTRUSTED} {{ set $cors ""; }} {COPY}', ["MEDIUM", "MEDIUM"]),
    ("", f'set $cors $http_origin; if ($arg_x) {{ break; }} {UNTRUSTED} {{ set $cors ""; }} {COPY}', ["MEDIUM"]),
    ("", f'set $cors $http_origin; {UNTRUSTED} {{ break; set $cors ""; }} {COPY}', ["MEDIUM"]),
    ("", f'set $cors $http_origin; {UNTRUSTED} {{ set $cors $cors; }} {COPY}', ["MEDIUM"]),
    ("", f'set $cors $http_origin; {UNTRUSTED} {{ set $vary ""; }} {COPY}', ["MEDIUM"]),
    ("", f'set $cors $http_origin; if ($request_method = POST) {{ set $cors ""; }} {COPY}', ["MEDIUM"]),
    ("", f'set $tmp $http_origin; set $cors $tmp; {UNTRUSTED} {{ set $tmp ""; }} {COPY}', ["MEDIUM"]),
    # an untrusted origin can give the flag a passing value
    ("", f'set $ok $arg_ok; if ($ok = "yes") {{ {REFLECT} }}', ["MEDIUM"]),
    ("", f'{TRUSTED} {{ set $ok "yes"; }} if ($ok != "yes") {{ {REFLECT} }}', ["MEDIUM"]),
    ("", f'set $ok "yes"; if ($arg_x) {{ set $ok "no"; }} if ($ok = "yes") {{ {REFLECT} }}', ["MEDIUM"]),
    ("", f'set $ok ""; if ($arg_x ~ "^(?<ok>.+)$") {{ set $x 1; }} if ($ok) {{ {REFLECT} }}', ["MEDIUM"]),
    ("", f'set $ok ""; set_unescape_uri $ok $arg_x; if ($ok) {{ {REFLECT} }}', ["MEDIUM"]),
    ("map $host $ok { default 1; }", f'if ($arg_x) {{ set $ok 0; }} if ($ok) {{ {REFLECT} }}', ["MEDIUM"]),
    ("map $host $g { default 1; } map $http_origin $ok { default $g; }", f'if ($ok = 1) {{ {REFLECT} }}', ["MEDIUM"]),
    ('map $http_origin $ok { default 0; "~^https://.*trusted\\.example$" 1; }', f'if ($ok) {{ {REFLECT} }}',
     ["MEDIUM", "HIGH"]),
    ("", 'set $ok "x";' + 'set $ok "$ok$ok";' * 64 + f'if ($ok = "yes") {{ {REFLECT} }}', ["MEDIUM"]),
    ("", f'{TRUSTED} {{ set $ok "yes"; }} if ($ok) {{ {REFLECT} }}', []),
    # the guard can be skipped
    ("", f'if ($request_method = OPTIONS) {{ return 204; }} {UNTRUSTED} {{ return 403; }} {REFLECT}', ["MEDIUM"]),
    ("", f'if ($arg_x) {{ return 404; }} {UNTRUSTED} {{ return 403; }} {REFLECT}', []),
    ("map $http_origin $bad { default 1; https://trusted.example 0; }",
     f'if ($arg_x) {{ set $bad 0; }} if ($bad = 1) {{ return 403; }} {REFLECT}', ["MEDIUM"]),
    ("map $http_origin $bad { default 1; https://trusted.example 0; }", f'if ($bad) {{ return 403; }} {REFLECT}', []),
])
def test_only_checks_that_cover_every_untrusted_origin_exempt_a_reflection(maps, body, severities):
    assert _severities("http { %s server { location / { %s } } }" % (maps, body)) == severities


@pytest.mark.parametrize("server,severities", [
    # a `rewrite` without a flag runs on to the guard
    (f'location / {{ rewrite ^/api/(.*)$ /v1/$1; {UNTRUSTED} {{ return 403; }} {REFLECT} }}', []),
    (f'location / {{ rewrite ^/api/(.*)$ /$1 break; {UNTRUSTED} {{ return 403; }} {REFLECT} }}', ["MEDIUM"]),
    (f'location / {{ set $cors $http_origin; rewrite ^/api/(.*)$ /v1/$1; {UNTRUSTED} {{ set $cors ""; }} {COPY} }}',
     []),
    (f'location / {{ set $cors $http_origin; rewrite ^/api/(.*)$ /$1 break; {UNTRUSTED} {{ set $cors ""; }} {COPY} }}',
     ["MEDIUM"]),
    # a response sent at `server` level does not carry a location's header, unless `error_page` sends it to one
    (f'if ($arg_r) {{ return 301 https://example.com$request_uri; }} {UNTRUSTED} {{ return 403; }}'
     f' location / {{ {REFLECT} }}', []),
    (f'rewrite ^/old https://example.com/new; {UNTRUSTED} {{ return 403; }} location / {{ {REFLECT} }}', []),
    (f'if ($arg_r) {{ return 301 https://example.com$request_uri; }} {UNTRUSTED} {{ return 403; }} {REFLECT}',
     ["MEDIUM"]),
    (f'if ($arg_r) {{ return 200 ok; }} {UNTRUSTED} {{ return 403; }} location / {{ {REFLECT} }}', []),
    (f'error_page 301 @app; if ($arg_r) {{ return 301 https://example.com$request_uri; }}'
     f' {UNTRUSTED} {{ return 403; }} location @app {{ {REFLECT} }}', ["MEDIUM"]),
    (f'rewrite ^/a /b last; {UNTRUSTED} {{ return 403; }} location / {{ {REFLECT} }}', ["MEDIUM"]),
    (f'if ($arg_x) {{ break; }} {UNTRUSTED} {{ return 403; }} location / {{ {REFLECT} }}', ["MEDIUM"]),
    # an internal redirect carries a flag set in another location
    (f'location /pub/ {{ set $ok yes; try_files $uri @app; }}'
     f' location @app {{ if ($ok = yes) {{ {REFLECT} }} }}', ["MEDIUM"]),
    (f'location /a {{ set $ok yes; rewrite ^ /b last; }} location /b {{ if ($ok = yes) {{ {REFLECT} }} }}', ["MEDIUM"]),
    (f'location /a {{ {TRUSTED} {{ set $ok yes; }} rewrite ^ /b last; }}'
     f' location /b {{ if ($ok = yes) {{ {REFLECT} }} }}', []),
    # the `set` directives at `server` level run first, wherever they are written
    (f'location / {{ set $ok "${{ok}}B"; if ($ok = AB) {{ {REFLECT} }} }} set $ok A;', ["MEDIUM"]),
    (f'location /b {{ set $ok "${{ok}}B"; if ($ok = AB) {{ {REFLECT} }} }}'
     f' location /a {{ set $ok A; rewrite ^ /b last; }}', ["MEDIUM"]),
    # a location that always replaces the variable first does not see another location's value
    (f'location /a {{ set $cors $http_origin; rewrite ^ /b last; }} location /b {{ {COPY} }}', ["MEDIUM"]),
    (f'location /a {{ set $cors $http_origin; rewrite ^ /b last; }} location /b {{ set $cors ""; {COPY} }}', []),
    (f'location /a {{ set $cors $http_origin; rewrite ^ /b last; }}'
     f' location /b {{ if ($arg_x) {{ break; }} set $cors ""; {COPY} }}', ["MEDIUM"]),
    (f'location /a {{ set $ok 1; rewrite ^ /b last; }}'
     f' location /b {{ {TRUSTED} {{ set $ok 1; }} if ($ok) {{ {REFLECT} }} }}', ["MEDIUM"]),
    (f'location /a {{ set $ok 1; rewrite ^ /b last; }}'
     f' location /b {{ set $ok ""; {TRUSTED} {{ set $ok 1; }} if ($ok) {{ {REFLECT} }} }}', []),
    (f'location /a {{ set $ok 1; rewrite ^ /b last; }} location /b {{ if ($ok) {{ {REFLECT} }} set $ok ""; }}',
     ["MEDIUM"]),
])
def test_guards_and_flags_follow_the_request_across_blocks(server, severities):
    assert _severities("http { server { %s } }" % server) == severities


@pytest.mark.parametrize("option,severity", [("", "MEDIUM"), ("-s 404", "HIGH"), ("-t text/html", "HIGH"), ("-a", "HIGH")])
def test_only_an_unconditional_headers_more_command_overrides(option, severity):
    config = (
        'http { server { more_set_headers "Access-Control-Allow-Origin: $http_origin";'
        ' more_set_headers "Access-Control-Allow-Credentials: true";'
        ' more_set_headers %s "Access-Control-Allow-Origin: https://trusted.example"; } }' % option
    )
    assert _severities(config) == [severity]
