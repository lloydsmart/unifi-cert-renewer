"""Exercise installed package version guards without Docker or package updates."""

import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
GUARD_SOURCES = [
    "deployment/unifi/Dockerfile",
    "scripts/validate-container-packaging.sh",
]
UNIFI_MINIMUMS = {
    "apt": "3.2.1ubuntu0.1",
    "apt-utils": "3.2.1ubuntu0.1",
    "curl": "8.18.0-1ubuntu2.8",
    "libapt-pkg7.0": "3.2.1ubuntu0.1",
    "libbrotli1": "1.2.0-3ubuntu0.1",
    "libc-bin": "2.43-2ubuntu2.9",
    "libc-gconv-modules-extra": "2.43-2ubuntu2.9",
    "libc6": "2.43-2ubuntu2.9",
    "libcurl4t64": "8.18.0-1ubuntu2.8",
    "libssl3t64": "3.5.5-1ubuntu3.8",
    "locales": "2.43-2ubuntu2.9",
    "login.defs": "1:4.17.4-2ubuntu3.2",
    "openjdk-25-jre-headless": "25.0.5.1+2-1~26.04.1",
    "openssl": "3.5.5-1ubuntu3.8",
    "openssl-provider-legacy": "3.5.5-1ubuntu3.8",
    "passwd": "1:4.17.4-2ubuntu3.2",
}
RENEWER_MINIMUMS = {
    "libc-bin": "2.41-12+deb13u6",
    "libc6": "2.41-12+deb13u6",
}
PACKAGE_STATUSES = [
    "installed",
    "config-files",
    "unpacked",
    "half-configured",
    "half-installed",
    "triggers-awaited",
    "triggers-pending",
    "not-installed",
    "",
    "invalid",
    " installed",
    "installed\ninvalid",
    "missing",
    "query-failed",
]
pytestmark = pytest.mark.skipif(
    os.name != "posix" or shutil.which("dpkg") is None,
    reason="Packaging guards require POSIX and Debian version comparison",
)


@pytest.mark.parametrize("source", GUARD_SOURCES)
@pytest.mark.parametrize("package", ["curl", "libcurl4t64"])
@pytest.mark.parametrize("status", PACKAGE_STATUSES)
@pytest.mark.parametrize(
    "version,accepted",
    [
        ("8.18.0-1ubuntu2.5", False),
        ("8.18.0-1ubuntu2.7", False),
        ("8.18.0-1ubuntu2.8", True),
        ("8.18.0-1ubuntu2.10", True),
        ("", False),
        ("invalid", False),
        ("missing", False),
        ("query-failed", False),
    ],
)
def test_curl_guards_check_each_installed_package(
    tmp_path, source, package, status, version, accepted
):
    _assert_installed_package_guard(
        tmp_path, source, package, status, version, accepted
    )


@pytest.mark.parametrize("source", GUARD_SOURCES)
@pytest.mark.parametrize("status", PACKAGE_STATUSES)
@pytest.mark.parametrize(
    "version,accepted",
    [
        ("25.0.4.1+1-1~26.04.4", False),
        ("25.0.5.0.3+1-3~26.04.1", False),
        ("25.0.5.1+2-1~26.04.1", True),
        ("25.0.5.1+2-1~26.04.2", True),
        ("", False),
        ("invalid", False),
        ("missing", False),
        ("query-failed", False),
    ],
)
def test_openjdk_guards_require_installed_security_fix(
    tmp_path, source, status, version, accepted
):
    _assert_installed_package_guard(
        tmp_path, source, "openjdk-25-jre-headless", status, version, accepted
    )


def _security_cases(minimum, older, newer):
    return [(status, minimum, True) for status in PACKAGE_STATUSES] + [
        ("installed", older, False),
        ("installed", newer, True),
        ("installed", "", False),
        ("installed", "invalid", False),
        ("installed", "missing", False),
        ("installed", "query-failed", False),
    ]


@pytest.mark.parametrize("source", GUARD_SOURCES)
@pytest.mark.parametrize(
    "package", ["libc-bin", "libc-gconv-modules-extra", "libc6", "locales"]
)
@pytest.mark.parametrize(
    "status,version,accepted",
    _security_cases("2.43-2ubuntu2.9", "2.43-2ubuntu2.8", "2.43-2ubuntu2.10"),
)
def test_unifi_glibc_guards_require_installed_security_fix(
    tmp_path, source, package, status, version, accepted
):
    _assert_installed_package_guard(
        tmp_path, source, package, status, version, accepted
    )


@pytest.mark.parametrize("source", GUARD_SOURCES)
@pytest.mark.parametrize("package", ["login.defs", "passwd"])
@pytest.mark.parametrize(
    "status,version,accepted",
    _security_cases("1:4.17.4-2ubuntu3.2", "1:4.17.4-2ubuntu3", "1:4.17.4-2ubuntu3.10"),
)
def test_unifi_shadow_guards_require_installed_security_fix(
    tmp_path, source, package, status, version, accepted
):
    _assert_installed_package_guard(
        tmp_path, source, package, status, version, accepted
    )


@pytest.mark.parametrize("package", RENEWER_MINIMUMS)
@pytest.mark.parametrize(
    "status,version,accepted",
    _security_cases("2.41-12+deb13u6", "2.41-12+deb13u5", "2.41-12+deb13u10"),
)
def test_renewer_glibc_guards_require_installed_security_fix(
    tmp_path, package, status, version, accepted
):
    _assert_installed_package_guard(
        tmp_path,
        "scripts/validate-container-packaging.sh",
        package,
        status,
        version,
        accepted,
        renewer=True,
    )


@pytest.mark.parametrize("source", GUARD_SOURCES)
@pytest.mark.parametrize("package", UNIFI_MINIMUMS)
@pytest.mark.parametrize("status", ["installed", "config-files"])
def test_all_unifi_minimums_are_enforced(tmp_path, source, package, status):
    version = "0" if status == "installed" else UNIFI_MINIMUMS[package]
    _assert_installed_package_guard(tmp_path, source, package, status, version, False)


def _assert_installed_package_guard(
    tmp_path, source, package, status, version, accepted, *, renewer=False
):
    text = (ROOT / source).read_text().replace("\\\n", "")

    if renewer:
        minimums = RENEWER_MINIMUMS
        guard = re.search(r"for package in libc-bin libc6; do\b.*?\bdone", text, re.S)
        assert guard is not None
        assert "ge 2.41-12+deb13u6" in guard.group()
    else:
        minimums = UNIFI_MINIMUMS
        guard = re.search(
            r"for requirement in\s+(?P<requirements>[^;]+);\s*do\b.*?\bdone",
            text,
            re.S,
        )
        assert guard is not None

        requirements = guard["requirements"].split()
        assert len(requirements) == len(minimums)
        assert dict(requirement.split("=", 1) for requirement in requirements) == (
            minimums
        )

    assert package in minimums

    # Every other package must report its own valid minimum version.
    # Execute the entire production guard, including its package iteration.
    package_cases = "".join(
        f"    {shlex.quote(name)}) minimum={shlex.quote(floor)} ;;\n"
        for name, floor in minimums.items()
    )

    query = tmp_path / "dpkg-query"
    query.write_text(
        "#!/bin/sh\n"
        'case "$2" in\n'
        "    '-f=${Version}') field=version ;;\n"
        "    '-f=${db:Status-Status}') field=status ;;\n"
        "    *) exit 2 ;;\n"
        "esac\n"
        'case "$3" in\n' + package_cases + "    *) exit 2 ;;\n"
        "esac\n"
        'if [ "$3" = "$TEST_PACKAGE" ]; then\n'
        '    if [ "$field" = status ]; then\n'
        "        value=$TEST_STATUS\n"
        "    else\n"
        "        value=$TEST_VERSION\n"
        "    fi\n"
        "else\n"
        '    if [ "$field" = status ]; then\n'
        "        value=installed\n"
        "    else\n"
        "        value=$minimum\n"
        "    fi\n"
        "fi\n"
        'case "$value" in\n'
        "    missing) exit 1 ;;\n"
        "    query-failed)\n"
        '        if [ "$field" = status ]; then\n'
        '            printf "%s" installed\n'
        "        else\n"
        '            printf "%s" "$minimum"\n'
        "        fi\n"
        "        exit 1 ;;\n"
        "esac\n"
        'printf "%s" "$value"\n'
    )
    query.chmod(0o700)

    result = subprocess.run(
        ["sh", "-ceu", guard.group()],
        env=os.environ
        | {
            "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
            "TEST_PACKAGE": package,
            "TEST_VERSION": version,
            "TEST_STATUS": status,
        },
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert (result.returncode == 0) is (accepted and status == "installed"), (
        result.stdout + result.stderr
    )
