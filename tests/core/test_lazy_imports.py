import pathlib
import subprocess
import sys

import pytest

import gixy

SCAN = """
import sys
from gixy.core.config import Config
from gixy.core.manager import Manager

with Manager(config=Config(allow_includes=False)) as manager:
    manager.audit(sys.argv[1], open(sys.argv[1], "rb"))
print(sorted({"requests", "tldextract"} & set(sys.modules)))
"""


@pytest.mark.parametrize(
    "config, loaded",
    [
        ("server { listen 80; location / { proxy_pass http://127.0.0.1:8080; } }", "[]"),
        ("server { listen 80; location / { proxy_pass http://example.com; } }", "['requests', 'tldextract']"),
    ],
)
def test_suffix_list_modules_load_only_to_look_up_a_name(tmp_path, config, loaded):
    path = tmp_path / "nginx.conf"
    path.write_text(config)
    result = subprocess.run(
        [sys.executable, "-c", SCAN, str(path)],
        cwd=pathlib.Path(gixy.__file__).parents[1],
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout.strip() == loaded
