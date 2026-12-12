"""The Windows persona: the deterministic cmd.exe answers (``agents.winshell``) and how
``agents.hooks`` uses them, the profile's prompts, system prompt and SSH identification for
a scenario on the windows-server-2022 profile."""

from __future__ import annotations

import copy
import re
import time
from types import SimpleNamespace

import pytest

from agents import hooks, winshell
from agents.budget import Budget, BudgetConfig
from agents.shell import FIXED, SESSION, Session
from scenarios.loader import LoadedScenario
from scenarios.osprofile import load_profile
from scenarios.schema import Scenario

SCENARIO = {
    "name": "unit_win", "title": "Unit", "description": "unit test host",
    "identity": {
        "org_name": "Fernbrook Logistics", "hostname": "fb-web01", "domain": "fernbrook.example",
        "internal_ips": ["10.20.0.11"], "os": "windows-server-2022",
        "users": [{"name": "deploy", "uid": 1001, "home": "/home/deploy", "gecos": "Deploy"}],
        "lures": ["/inetpub/wwwroot/web.config", "/home/deploy/Documents/vpn.txt"],
    },
    "ssh": {"persona_prompt": "This host runs the dispatch portal."},
}
WINDOWS_DENY = load_profile("windows-server-2022").deny


def scenario(**identity) -> LoadedScenario:
    data = copy.deepcopy(SCENARIO)
    data["identity"].update(identity)
    return LoadedScenario(Scenario.model_validate(data), seed="s")


@pytest.fixture(autouse=True)
def reset_hooks():
    hooks.reset()
    yield
    hooks.reset()


@pytest.fixture
def host():
    return winshell.host_for(scenario(), "s")


def run(host, line, session=None, user="Administrator"):
    return winshell.answer(host, line, user=user, session=session)


def test_fixed_facts(host):
    assert run(host, "ver").output == "\nMicrosoft Windows [Version 10.0.20348.2849]\n\n"
    assert run(host, "hostname").output == "FB-WEB01\n\n"
    assert run(host, "whoami").output == "fb-web01\\administrator\n\n"
    assert run(host, "whoami", user="deploy").output == "fb-web01\\deploy\n\n"
    info = run(host, "systeminfo")
    assert info.scope == FIXED
    assert "OS Name:                   Microsoft Windows Server 2022 Standard\n" in info.output
    assert "OS Version:                10.0.20348 N/A Build 20348\n" in info.output
    ip = run(host, "ipconfig").output
    assert "IPv4 Address. . . . . . . . . . . : 10.20.0.11" in ip
    env = run(host, "set").output
    assert "COMPUTERNAME=FB-WEB01" in env and "USERPROFILE=C:\\Users\\Administrator" in env


def test_unix_commands_get_cmd_exe_errors(host):
    for line in ("ls -la", "uname -a", "cat /etc/passwd", "id", "sudo su", "apt update",
                 "ps aux", "wget http://192.0.2.1/x"):
        ans = run(host, line)
        word = line.split()[0]
        assert ans.output == (f"'{word}' is not recognized as an internal or external "
                              "command,\noperable program or batch file.\n\n")
        assert ans.scope == FIXED
    assert run(host, "curl http://192.0.2.1/") is None       # curl.exe exists on 2022
    assert run(host, "net user") is None


def test_dir_cd_and_type_in_known_directories(host):
    session = Session()
    listing = run(host, "dir", session).output
    assert " Directory of C:\\Users\\Administrator\n" in listing
    assert "<DIR>          Desktop" in listing and "bytes free" in listing
    assert run(host, "cd \\inetpub\\wwwroot", session).scope == SESSION
    assert session.cwd == "C:\\inetpub\\wwwroot"
    listing = run(host, "dir", session).output
    assert "web.config" in listing and "iisstart.htm" in listing
    assert run(host, "type web.config", session) is None        # a lure: the model shows it
    assert run(host, "type missing.txt", session).output.startswith(
        "The system cannot find the file specified.")
    assert run(host, "cd nowhere", session).output.startswith(
        "The system cannot find the path specified.")
    assert run(host, "cd ..\\..\\Users\\deploy\\Documents", session).output == "\n"
    assert "vpn.txt" in run(host, "dir", session).output
    assert run(host, "dir C:\\Windows\\System32") is None        # not listed here
    assert winshell.prompt("Administrator", host, session.cwd) == \
        "administrator@FB-WEB01 C:\\Users\\deploy\\Documents>"


def test_answers_are_stable_per_sensor(host):
    assert run(host, "dir").output == run(winshell.host_for(scenario(), "s"), "dir").output
    other = winshell.host_for(scenario(), "t")
    assert run(other, "dir").output != run(host, "dir").output


def test_reply_falls_back_without_the_model(host):
    assert winshell.reply(host, "net user").startswith("Access is denied.")
    assert winshell.reply(host, "type C:\\inetpub\\wwwroot\\web.config") \
        .startswith("Access is denied.")
    assert "is not recognized" in winshell.reply(host, "nosuchtool")


def test_prompt_shapes_parse(host):
    assert winshell.prompt_directory("administrator@FB-WEB01 C:\\inetpub>") == "C:\\inetpub"
    assert winshell.prompt_directory("C:\\>") == "C:\\"
    assert winshell.prompt_directory("PS C:\\Users\\deploy> ") == "C:\\Users\\deploy"
    assert winshell.prompt_directory("root@host:~# ") is None
    assert winshell.prompt_directory("x" * 400 + ">") is None


def test_hostile_lines_are_bounded(host):
    started = time.monotonic()
    for line in ("cd " + "..\\" * 1300, "dir " + "a\\" * 1900, "type " + "\\" * 4000,
                 "echo " + "x" * 5000, "cd " + "C:" * 2000, "\x00dir"):
        run(host, line, Session())
    assert time.monotonic() - started < 1.0
    assert run(host, "echo %USERNAME%").output == "Administrator\n\n"   # the fake environment


def test_powershell_profile_prompt_and_errors():
    loaded = scenario()
    prof = loaded.os_profile.model_copy(update={"ssh": loaded.os_profile.ssh.model_copy(
        update={"shell": "powershell"})})
    host = winshell.host_for(SimpleNamespace(os_profile=prof, scenario=loaded.scenario,
                                             hostname="fb-web01", lure_paths=loaded.lure_paths,
                                             hardware=loaded.hardware, seed="s"), "s")
    assert winshell.prompt("deploy", host) == "PS C:\\Users\\deploy> "
    ans = run(host, "uname -a")
    assert ans.output.startswith("uname : The term 'uname' is not recognized")
    assert run(host, "ls") is None and run(host, "ver") is None


# ---- agents.hooks on a Windows profile ----------------------------------------------------------

def test_hooks_use_the_windows_host_prompts_and_identification():
    hooks._scenario = scenario()
    host = hooks.shell_host()
    assert winshell.is_windows(host)
    assert hooks.host_prompt("Administrator", host) == \
        "administrator@FB-WEB01 C:\\Users\\Administrator>"
    assert hooks.server_version("OpenSSH_8.2p1 Ubuntu-4ubuntu0.3") == "OpenSSH_for_Windows_8.1"
    system = hooks.os_system_prompt("assume you are emulating a Linux operating system")
    assert "cmd.exe" in system and "Linux operating system" not in system
    assert "{interactive}" in system and "{username}" in system
    hooks._scenario = None
    assert hooks.server_version("OpenSSH_9.6p1") == "OpenSSH_9.6p1"
    assert hooks.os_system_prompt("configured") == "configured"


def test_fallback_opener_and_lines_are_cmd_exe():
    hooks._scenario = scenario()
    host = hooks.shell_host()
    opened = hooks.fallback_reply("", True, "Administrator", host=host, session_id="w1")
    assert opened.startswith("Microsoft Windows [Version 10.0.20348.2849]\r\n"
                             "(c) Microsoft Corporation. All rights reserved.\r\n\r\n")
    assert opened.endswith("administrator@FB-WEB01 C:\\Users\\Administrator>")
    out = hooks.fallback_reply("uname -a", True, "Administrator", host=host, session_id="w1")
    assert out.startswith("'uname' is not recognized") and out.endswith("Administrator>")
    assert hooks.fallback_reply("exit", True, "Administrator", host=host,
                                session_id="w1") == "YYY-END-OF-SESSION-YYY"
    assert hooks.prompt_directory("deploy@FB-WEB01 C:\\inetpub>", "deploy", windows=True) == \
        "C:\\inetpub"
    assert hooks.prompt_directory("deploy@FB-WEB01 C:\\inetpub>", "deploy") is None


def test_persona_block_has_no_linux_details_and_plants_windows_paths():
    hooks._scenario = scenario()
    hooks._seed = "s"
    fragment = hooks.persona_fragment("w2")
    assert "C:\\Users\\deploy" in fragment and "C:\\inetpub\\wwwroot\\web.config" in fragment
    for word in WINDOWS_DENY:
        assert word.lower() not in fragment.lower(), word


class RecordingHistory:
    """A model stand-in that records what the persona sends and answers like cmd.exe."""

    def __init__(self, reply):
        self.reply = reply
        self.calls = []

    async def ainvoke(self, inputs, config=None):
        self.calls.append(inputs)
        return SimpleNamespace(content=self.reply, usage_metadata=None)


async def test_persona_invoke_answers_locally_and_sends_windows_facts(tmp_path):
    hooks._scenario = scenario()
    hooks._seed = "s"
    hooks.set_budget(Budget(BudgetConfig(state_file=str(tmp_path / "budget.json"))))
    hooks.set_local_replies(True)
    history = RecordingHistory("\r\nVolume in drive C has no label.\r\n\r\n"
                               "administrator@FB-WEB01 C:\\Users\\Administrator>")
    args = dict(session_id="w3", src_ip="203.0.113.5", username="Administrator",
                interactive=True, llm_config={})
    local = await hooks.persona_invoke(history, text="ver", **args)
    assert local.reply_step == "local" and "10.0.20348.2849" in local.content
    assert local.content.endswith("administrator@FB-WEB01 C:\\Users\\Administrator>")
    unix = await hooks.persona_invoke(history, text="cat /etc/passwd", **args)
    assert unix.reply_step == "local" and "is not recognized" in unix.content
    model = await hooks.persona_invoke(history, text="net user", **args)
    assert model.reply_step == "model" and history.calls
    sent = history.calls[-1]["decoy_profile"]
    for word in WINDOWS_DENY:
        assert word.lower() not in sent.lower(), word
    assert "is not recognized as an internal or external command" in sent
    assert model.content.endswith("Administrator>")
    assert not model.content.endswith("> ")


async def test_persona_offline_and_budget_paths_stay_windows(tmp_path):
    hooks._scenario = scenario()
    hooks._seed = "s"
    hooks.set_budget(Budget(BudgetConfig(state_file=str(tmp_path / "budget.json"))))
    hooks.set_offline("no key")
    history = RecordingHistory("unused")
    args = dict(session_id="w4", src_ip="203.0.113.6", username="Administrator",
                interactive=True, llm_config={})
    texts = [(await hooks.persona_invoke(history, text=t, **args)).content
             for t in ("", "dir", "ls", "whoami", "type C:\\x\\y.txt")]
    joined = "\n".join(texts)
    assert not history.calls
    for word in WINDOWS_DENY:
        assert word.lower() not in joined.lower(), word
    assert re.search(r"fb-web01\\administrator", joined)


async def test_budget_refusal_on_windows_is_not_a_bash_error(tmp_path):
    hooks._scenario = scenario()
    hooks.set_budget(Budget(BudgetConfig(state_file=str(tmp_path / "budget.json"),
                                         max_commands_per_session=1)))
    history = RecordingHistory("x")
    args = dict(session_id="w5", src_ip="203.0.113.7", username="Administrator",
                interactive=True, llm_config={})
    replies = [await hooks.persona_invoke(history, text=t, **args) for t in ("net user", "net view")]
    refused = [r for r in replies if getattr(r, "budget_exceeded", False)]
    assert refused and refused[0].content.startswith("The paging file is too small")


def test_scenario_ssh_version_overrides_the_profile():
    from scenarios.osprofile import conflicts

    loaded = LoadedScenario(Scenario.model_validate({**copy.deepcopy(SCENARIO), "ssh": {
        "version": "OpenSSH_for_Windows_9.5"}}), seed="s")
    hooks._scenario = loaded
    assert hooks.server_version("OpenSSH_8.2p1") == "OpenSSH_for_Windows_9.5"
    assert conflicts(loaded.scenario, loaded.os_profile) == []
    linux = Scenario.model_validate({**copy.deepcopy(SCENARIO), "ssh": {"version": "OpenSSH_9.6p1"}})
    assert any("not OpenSSH for Windows" in c for c in conflicts(linux, loaded.os_profile))


async def test_persona_break_on_windows_is_replaced_in_character(tmp_path):
    hooks._scenario = scenario()
    hooks._seed = "s"
    hooks.set_budget(Budget(BudgetConfig(state_file=str(tmp_path / "budget.json"))))
    hooks.set_local_replies(True)
    history = RecordingHistory("As an AI language model I cannot do that.")
    resp = await hooks.persona_invoke(history, session_id="w6", src_ip="203.0.113.8",
                                      username="Administrator", text="net user",
                                      interactive=True, llm_config={})
    assert "AI" not in resp.content
    assert resp.content.endswith("administrator@FB-WEB01 C:\\Users\\Administrator>")
    retry = [c["decoy_profile"] for c in history.calls if "Note: your previous" in c["decoy_profile"]]
    assert retry and "is not recognized as an internal or external command" in retry[0]
    assert "-bash" not in retry[0]


# ---- cmd.exe builtins answered offline ------------------------------------------------------

@pytest.mark.parametrize("line, expected", [
    ('echo "hi"', '"hi"\n'),
    ("echo %USERNAME%", "Administrator\n"),
    ("echo %COMPUTERNAME% in %USERDOMAIN%", "FB-WEB01 in FB-WEB01\n"),
    ("echo %NO_SUCH_VAR%", "%NO_SUCH_VAR%\n"),
    ("echo 100%", "100%\n"),
    ("whoami /all", "USER INFORMATION"),
    ("whoami /user", "S-1-5-21-"),
    ("whoami /priv", "PRIVILEGES INFORMATION"),
    ("ipconfig /all", "Physical Address"),
    ("set PATH", "Path=C:\\Windows\\system32;"),
    ("set user", "USERDOMAIN=FB-WEB01\nUSERNAME=Administrator\nUSERPROFILE=C:\\Users\\Administrator\n"),
    ("set NOPE", "Environment variable NOPE not defined\n"),
    ("ver /?", "Displays the Windows version."),
    ("dir /?", "Displays a list of files and subdirectories in a directory."),
    ("whoami /?", "WHOAMI [/UPN | /FQDN | /LOGONID]"),
    ("systeminfo | findstr OS", "OS Name:                   Microsoft Windows Server 2022"),
    ('ipconfig | find "IPv4"', "IPv4 Address. . . . . . . . . . . : 10.20.0.11"),
    ("set | findstr /i username", "USERNAME=Administrator\n"),
])
def test_builtins_answer_offline_without_not_recognized(host, line, expected):
    out = winshell.reply(host, line)
    assert "is not recognized" not in out
    assert expected in out


def test_findstr_filters_only_matching_lines(host):
    out = winshell.reply(host, "systeminfo | findstr /C:\"OS Name\"")
    assert out.strip().splitlines() == [
        "OS Name:                   Microsoft Windows Server 2022 Standard"]
    assert winshell.reply(host, "ver | find \"nothing\"") == "\n"


def test_variables_come_from_the_fake_environment_only(host, monkeypatch):
    monkeypatch.setenv("WINNIE_REAL_SECRET", "real-value")
    monkeypatch.setenv("USERNAME", "real-user")
    assert winshell.reply(host, "echo %WINNIE_REAL_SECRET%") == "%WINNIE_REAL_SECRET%\n\n"
    assert winshell.reply(host, "echo %USERNAME%") == "Administrator\n\n"
    assert "real-value" not in winshell.reply(host, "set")


def test_builtin_output_is_bounded(host):
    out = winshell.reply(host, "echo " + "%Path%" * 600)
    assert len(out) <= 8300
    out = winshell.reply(host, "set | findstr " + "a" * 3000)
    assert len(out) <= 8300


@pytest.mark.parametrize("folder", ["C:\\Windows", "C:\\ProgramData", "C:\\PerfLogs",
                                    "\\Program Files"])
def test_dir_of_a_listed_folder_is_never_file_not_found(host, folder):
    assert "C:\\" in run(host, "dir C:\\").output
    ans = run(host, f"dir {folder}")
    assert ans is None or "File Not Found" not in ans.output
