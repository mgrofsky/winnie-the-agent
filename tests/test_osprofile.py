"""OS profiles: the shipped data files, their validation and bounds, the ``[identity] os``
key and the check's report of values that contradict the profile."""

from __future__ import annotations

import copy

import pytest
from pydantic import ValidationError

from scenarios import check
from scenarios.loader import LoadedScenario
from scenarios.osprofile import (
    MAX_PROFILE_BYTES,
    OsProfile,
    ProfileError,
    conflicts,
    list_profiles,
    load_profile,
)
from scenarios.schema import Scenario

BASE = {
    "name": "unit_os", "title": "Unit", "description": "unit test scenario",
    "identity": {"org_name": "Example Org", "hostname": "web01", "domain": "example.test",
                 "internal_ips": ["10.0.0.5"], "os": "windows-server-2022",
                 "lures": ["/inetpub/wwwroot/web.config", "/home/deploy/notes.txt"],
                 "users": [{"name": "deploy", "uid": 1000, "home": "/home/deploy"}]},
}


def scenario(**identity) -> Scenario:
    data = copy.deepcopy(BASE)
    data["identity"].update(identity)
    data["identity"] = {k: v for k, v in data["identity"].items() if v is not None}
    return Scenario.model_validate(data)


def test_three_profiles_ship_and_load():
    assert {"windows-server-2022", "ubuntu-24.04", "debian-12"} <= set(list_profiles())
    win = load_profile("windows-server-2022")
    assert win.windows and win.ssh.shell == "cmd" and win.http.server == "Microsoft-IIS/10.0"
    assert win.ssh.version.startswith("OpenSSH_for_Windows_")
    for name in ("ubuntu-24.04", "debian-12"):
        prof = load_profile(name)
        assert prof.family == "linux" and prof.ssh.shell == "bash"
        assert prof.kernel_for("web01").startswith("Linux web01 ")


def test_windows_paths_translate():
    win = load_profile("windows-server-2022")
    assert win.path("/home/deploy/.ssh/id_rsa") == "C:\\Users\\deploy\\.ssh\\id_rsa"
    assert win.path("/root/creds.txt") == "C:\\Users\\Administrator\\creds.txt"
    assert win.path("/inetpub/wwwroot/web.config") == "C:\\inetpub\\wwwroot\\web.config"
    assert win.home("deploy") == "C:\\Users\\deploy"
    assert load_profile("debian-12").path("/home/a/b") == "/home/a/b"


def test_os_fills_identity_without_marking_it_set():
    sc = scenario()
    ident = sc.identity
    assert ident.os_pretty_name == "Microsoft Windows Server 2022 Standard"
    assert ident.kernel.startswith("Microsoft Windows [Version 10.0.20348")
    assert "kernel" not in ident.model_fields_set
    linux = scenario(os="ubuntu-24.04", lures=["/srv/app/.env"])
    assert linux.identity.kernel.startswith("Linux web01 6.8.0")


def test_without_os_the_os_strings_stay_required():
    with pytest.raises(ValidationError, match="os_pretty_name and kernel required"):
        scenario(os=None)
    sc = scenario(os=None, os_pretty_name="Debian GNU/Linux 12", kernel="Linux web01 6.1.0")
    assert LoadedScenario(scenario=sc, seed="t").os_profile is None


def test_unknown_profile_is_a_load_error_the_check_names(tmp_path, capsys, monkeypatch):
    with pytest.raises(ValidationError, match="unknown os profile 'windows-xp'"):
        scenario(os="windows-xp")
    pack = tmp_path / "unit_os"
    pack.mkdir()
    pack.joinpath("scenario.toml").write_text(
        'name = "unit_os"\ntitle = "t"\ndescription = "d"\n[identity]\norg_name = "Example Org"\n'
        'hostname = "web01"\ndomain = "example.test"\ninternal_ips = ["10.0.0.5"]\n'
        'os = "windows-xp"\n', encoding="utf-8")
    import scenarios.loader as loader

    monkeypatch.setattr(loader, "SCENARIOS_DIR", tmp_path)
    assert check.main(["unit_os"]) == 1
    assert "unknown os profile 'windows-xp'" in capsys.readouterr().out


def test_bad_profile_names_are_refused():
    for name in ("../etc/passwd", "Windows", "", "a" * 60):
        with pytest.raises(ProfileError):
            load_profile(name)
    with pytest.raises(ValidationError):
        scenario(os="../x")


def _profile_data() -> dict:
    return load_profile("windows-server-2022").model_dump()


def test_profile_values_are_bounded_and_checked(tmp_path):
    data = _profile_data()
    data["ssh"] = dict(data["ssh"], shell="bash")
    with pytest.raises(ValidationError, match="cmd or powershell"):
        OsProfile.model_validate(data)
    data = _profile_data()
    data["home_root"] = "/home"
    with pytest.raises(ValidationError, match="not a windows path"):
        OsProfile.model_validate(data)
    data = _profile_data()
    data["http"] = dict(data["http"], server="x" * 300)
    with pytest.raises(ValidationError):
        OsProfile.model_validate(data)
    data = _profile_data()
    data["deny"] = ["ok", "bad\nline"]
    with pytest.raises(ValidationError):
        OsProfile.model_validate(data)
    data = _profile_data()
    data["unexpected"] = 1
    with pytest.raises(ValidationError):
        OsProfile.model_validate(data)
    big = tmp_path / "big-one.toml"
    big.write_text("# " + "x" * MAX_PROFILE_BYTES, encoding="utf-8")
    with pytest.raises(ProfileError, match="larger than"):
        load_profile("big-one", tmp_path)
    tmp_path.joinpath("wrong.toml").write_text('name = "other"\n', encoding="utf-8")
    with pytest.raises(ProfileError, match="not valid"):
        load_profile("wrong", tmp_path)


def test_a_clean_windows_scenario_has_no_conflicts():
    sc = scenario()
    assert conflicts(sc, load_profile("windows-server-2022")) == []


def test_contradicting_values_are_reported():
    sc = scenario(kernel="Linux web01 6.8.0-45-generic x86_64 GNU/Linux",
                  os_pretty_name="Ubuntu 24.04.1 LTS",
                  lures=["/etc/shadow"],
                  users=[{"name": "svc", "uid": 999, "home": "/var/lib/svc"}])
    data = sc.model_dump()
    data["services"] = {"http": {"enabled": True, "port": 0, "server_header": "nginx/1.24.0"},
                        "ftp": {"enabled": True, "port": 0, "banner": "(vsFTPd 3.0.5)"}}
    data["identity"] = {k: v for k, v in BASE["identity"].items()} | {
        "kernel": "Linux web01 6.8.0-45-generic x86_64 GNU/Linux",
        "os_pretty_name": "Ubuntu 24.04.1 LTS", "lures": ["/etc/shadow"],
        "users": [{"name": "svc", "uid": 999, "home": "/var/lib/svc"}]}
    sc = Scenario.model_validate(data)
    found = "\n".join(conflicts(sc, load_profile("windows-server-2022")))
    for text in ("identity.kernel", "identity.os_pretty_name", "identity.lures '/etc/shadow'",
                 "home '/var/lib/svc'", "services.http.server_header", "services.ftp.banner"):
        assert text in found
    linux = Scenario.model_validate(dict(data, identity=dict(
        data["identity"], os="debian-12", kernel="Microsoft Windows [Version 10.0.20348.1]",
        os_pretty_name="Debian GNU/Linux 12 (bookworm)", lures=[], users=[]),
        services={"http": {"enabled": True, "port": 0, "server_header": "Microsoft-IIS/10.0"}}))
    found = "\n".join(conflicts(linux, load_profile("debian-12")))
    assert "not a Linux uname line" in found and "Microsoft-IIS" in found


@pytest.mark.parametrize("path", [("version",), ("build",), ("postgres", "full_version"),
                                  ("mssql", "full_version")])
def test_a_windows_profile_must_set_the_strings_with_no_windows_fallback(path):
    data = _profile_data()
    if len(path) == 1:
        data[path[0]] = ""
    else:
        data[path[0]] = dict(data[path[0]], **{path[1]: " " if path[0] == "mssql" else ""})
    with pytest.raises(ValidationError, match="must be set"):
        OsProfile.model_validate(data)


def test_a_linux_profile_may_leave_postgres_full_version_empty():
    data = load_profile("ubuntu-24.04").model_dump()
    assert data["postgres"]["full_version"] == ""
    OsProfile.model_validate(data)
