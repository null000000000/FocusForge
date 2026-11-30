"""Unit tests for focusforge.service.app_enforcer."""

from __future__ import annotations

import os
from unittest.mock import MagicMock, patch

import psutil

from focusforge.core.models import AllowedApp
from focusforge.service.app_enforcer import AppEnforcer, _build_psutil_snapshot


def _app(exe_name: str, *, exe_path: str = "", allow_children: bool = True) -> AllowedApp:
    return AllowedApp(
        id=1,
        profile_id=1,
        display_name=exe_name,
        exe_name=exe_name,
        exe_path=exe_path,
        allow_children=allow_children,
    )


def test_minimize_mode_enforces_unallowed_and_skips_already_minimized() -> None:
    minimized: list[int] = []
    killed: list[int] = []
    proc_map = {
        100: {"pid": 100, "ppid": 1, "name": "Code.exe", "exe": r"C:\Apps\Code.exe", "create_time": 10.0},
        200: {"pid": 200, "ppid": 1, "name": "discord.exe", "exe": r"C:\Apps\discord.exe", "create_time": 20.0},
        201: {"pid": 201, "ppid": 1, "name": "steam.exe", "exe": r"C:\Apps\steam.exe", "create_time": 25.0},
    }
    windows = [
        {"hwnd": 11, "pid": 100, "title": "VS Code", "visible": True, "minimized": False},
        {"hwnd": 22, "pid": 200, "title": "Discord", "visible": True, "minimized": False},
        {"hwnd": 23, "pid": 201, "title": "Steam", "visible": True, "minimized": True},
        {"hwnd": 24, "pid": 200, "title": "Hidden", "visible": False, "minimized": False},
    ]

    enforcer = AppEnforcer(
        allowed_apps=[_app("Code.exe")],
        app_enforcement_mode="MINIMIZE",
        window_enumerator=lambda: windows,
        process_map=proc_map,
        minimize_fn=lambda hwnd: minimized.append(hwnd) or True,
        kill_fn=lambda pid: killed.append(pid) or True,
        self_pids={9999},
    )

    summary = enforcer.enforce_once()
    assert isinstance(summary, dict)
    assert summary["allowed"] == [100]
    assert summary["minimized"] == [22]
    assert summary["killed"] == []
    assert minimized == [22]
    assert killed == []


def test_process_tree_inheritance_respects_allow_children_and_exe_path() -> None:
    minimized: list[int] = []
    proc_map = {
        10: {"pid": 10, "ppid": 1, "name": "Code.exe", "exe": r"C:\Program Files\VSCode\Code.exe", "create_time": 100.0},
        11: {"pid": 11, "ppid": 10, "name": "cmd.exe", "exe": r"C:\Windows\System32\cmd.exe", "create_time": 110.0},
        12: {"pid": 12, "ppid": 11, "name": "python.exe", "exe": r"C:\Python\python.exe", "create_time": 120.0},
        20: {"pid": 20, "ppid": 1, "name": "explorer.exe", "exe": r"C:\Windows\explorer.exe", "create_time": 50.0},
        21: {"pid": 21, "ppid": 20, "name": "notepad.exe", "exe": r"C:\Windows\notepad.exe", "create_time": 130.0},
        30: {"pid": 30, "ppid": 1, "name": "tool.exe", "exe": r"C:\Temp\tool.exe", "create_time": 140.0},
    }
    windows = [
        {"hwnd": 101, "pid": 12, "visible": True, "minimized": False},
        {"hwnd": 102, "pid": 21, "visible": True, "minimized": False},
        {"hwnd": 103, "pid": 30, "visible": True, "minimized": False},
    ]

    rules = [
        _app("Code.exe", exe_path=r"c:\program files\vscode\code.exe", allow_children=True),
        _app("explorer.exe", allow_children=False),
        _app("tool.exe", exe_path=r"C:\Trusted\tool.exe", allow_children=False),
    ]

    enforcer = AppEnforcer(
        allowed_apps=rules,
        app_enforcement_mode="MINIMIZE",
        window_enumerator=lambda: windows,
        process_map=proc_map,
        minimize_fn=lambda hwnd: minimized.append(hwnd) or True,
    )

    summary = enforcer.enforce_once()
    assert summary["allowed"] == [12]
    assert summary["minimized"] == [102, 103]


def test_process_tree_cycle_and_create_time_pid_reuse_guards() -> None:
    minimized: list[int] = []
    # 500 -> 501 -> 500 cycle; 601 has parent 600 whose create_time > child create_time (PID reused)
    proc_map = {
        500: {"pid": 500, "ppid": 501, "name": "a.exe", "exe": "", "create_time": 10.0},
        501: {"pid": 501, "ppid": 500, "name": "b.exe", "exe": "", "create_time": 10.0},
        600: {"pid": 600, "ppid": 1, "name": "Code.exe", "exe": "", "create_time": 900.0},
        601: {"pid": 601, "ppid": 600, "name": "game.exe", "exe": "", "create_time": 100.0},
    }
    windows = [
        {"hwnd": 1, "pid": 500, "visible": True, "minimized": False},
        {"hwnd": 2, "pid": 601, "visible": True, "minimized": False},
    ]
    enforcer = AppEnforcer(
        allowed_apps=[_app("Code.exe", allow_children=True)],
        app_enforcement_mode="MINIMIZE",
        window_enumerator=lambda: windows,
        process_map=proc_map,
        minimize_fn=lambda hwnd: minimized.append(hwnd) or True,
    )
    summary = enforcer.enforce_once()
    assert summary["minimized"] == [1, 2]
    assert summary["allowed"] == []


def test_auto_protection_never_kills_critical_self_or_unresolved_processes() -> None:
    killed: list[int] = []
    minimized: list[int] = []

    def _lookup(pid: int) -> dict | None:
        if pid == 300:
            raise psutil.AccessDenied(pid)
        if pid == 301:
            raise psutil.NoSuchProcess(pid)
        data = {
            100: {"pid": 100, "ppid": 1, "name": "dwm.exe", "exe": r"C:\Windows\System32\dwm.exe", "create_time": 1.0},
            101: {"pid": 101, "ppid": 1, "name": "csrss.exe", "exe": r"C:\Windows\System32\csrss.exe", "create_time": 1.0},
            102: {"pid": 102, "ppid": 1, "name": "lsass.exe", "exe": r"C:\Windows\System32\lsass.exe", "create_time": 1.0},
            103: {"pid": 103, "ppid": 1, "name": "explorer.exe", "exe": r"C:\Windows\explorer.exe", "create_time": 1.0},
            200: {"pid": 200, "ppid": 1, "name": "pythonw.exe", "exe": "", "create_time": 2.0},
            201: {"pid": 201, "ppid": 1, "name": "FocusForge-UI.exe", "exe": "", "create_time": 2.0},
            os.getpid(): {"pid": os.getpid(), "ppid": 1, "name": "python.exe", "exe": "", "create_time": 2.0},
            400: {"pid": 400, "ppid": 1, "name": "distraction.exe", "exe": "", "create_time": 3.0},
        }
        return data.get(pid)

    windows = [
        {"hwnd": 1, "pid": 100, "visible": True, "minimized": False},
        {"hwnd": 2, "pid": 101, "visible": True, "minimized": False},
        {"hwnd": 3, "pid": 102, "visible": True, "minimized": False},
        {"hwnd": 4, "pid": 103, "visible": True, "minimized": False},
        {"hwnd": 5, "pid": 200, "visible": True, "minimized": False},
        {"hwnd": 6, "pid": 201, "visible": True, "minimized": False},
        {"hwnd": 7, "pid": os.getpid(), "visible": True, "minimized": False},
        {"hwnd": 8, "pid": 300, "visible": True, "minimized": False},
        {"hwnd": 9, "pid": 301, "visible": True, "minimized": False},
        {"hwnd": 10, "pid": 400, "visible": True, "minimized": False},
    ]

    enforcer = AppEnforcer(
        allowed_apps=[],
        app_enforcement_mode="FORCE_CLOSE",
        window_enumerator=lambda: windows,
        process_lookup=_lookup,
        minimize_fn=lambda hwnd: minimized.append(hwnd) or True,
        kill_fn=lambda pid: killed.append(pid) or True,
        self_pids={200},
    )

    summary = enforcer.enforce_once()
    assert summary["killed"] == [400]
    assert killed == [400]
    assert set(summary["protected"]) == {100, 101, 102, 103, 200, 201, os.getpid(), 300, 301}


def test_uwp_application_frame_host_resolves_child_pid() -> None:
    minimized: list[int] = []
    killed: list[int] = []
    proc_map = {
        50: {"pid": 50, "ppid": 1, "name": "ApplicationFrameHost.exe", "exe": "", "create_time": 1.0},
        51: {"pid": 51, "ppid": 1, "name": "CalculatorApp.exe", "exe": "", "create_time": 2.0},
        52: {"pid": 52, "ppid": 1, "name": "XboxGameBar.exe", "exe": "", "create_time": 3.0},
    }
    windows = [
        {"hwnd": 701, "pid": 50, "class_name": "ApplicationFrameWindow", "visible": True, "minimized": False},
        {"hwnd": 702, "pid": 50, "class_name": "ApplicationFrameWindow", "visible": True, "minimized": False},
    ]

    def _uwp_resolver(hwnd: int, host_pid: int) -> int:
        return 51 if hwnd == 701 else 52

    enforcer = AppEnforcer(
        allowed_apps=[_app("CalculatorApp.exe")],
        app_enforcement_mode="FORCE_CLOSE",
        window_enumerator=lambda: windows,
        process_map=proc_map,
        uwp_child_resolver=_uwp_resolver,
        minimize_fn=lambda hwnd: minimized.append(hwnd) or True,
        kill_fn=lambda pid: killed.append(pid) or True,
    )

    summary = enforcer.enforce_once()
    assert summary["allowed"] == [51]
    assert summary["killed"] == [52]
    assert 50 not in killed

    # Also verify MINIMIZE mode minimizes the top-level ApplicationFrameWindow hwnd
    summary_min = enforcer.enforce_once(app_enforcement_mode="MINIMIZE")
    assert summary_min["minimized"] == [702]
    assert minimized == [702]


def test_enum_windows_handles_zero_return_on_isolated_desktop() -> None:
    fake_user32 = MagicMock()
    fake_user32.EnumWindows.return_value = 0
    with patch("focusforge.service.app_enforcer._get_user32", return_value=fake_user32):
        enforcer = AppEnforcer()
        windows = enforcer.enumerate_visible_windows()
        assert windows == []


def test_explorer_launched_focusforge_ui_and_daemon_python_processes_are_protected() -> None:
    killed: list[int] = []
    minimized: list[int] = []
    proc_map = {
        20: {
            "pid": 20,
            "ppid": 1,
            "name": "explorer.exe",
            "exe": r"C:\Windows\explorer.exe",
            "cmdline": [r"C:\Windows\explorer.exe"],
            "create_time": 10.0,
        },
        301: {
            "pid": 301,
            "ppid": 20,
            "name": "pythonw.exe",
            "exe": r"C:\Python314\pythonw.exe",
            "cmdline": [r"C:\Python314\pythonw.exe", "-m", "focusforge.ui.app"],
            "create_time": 20.0,
        },
        302: {
            "pid": 302,
            "ppid": 20,
            "name": "python.exe",
            "exe": r"C:\Python314\python.exe",
            "cmdline": [r"C:\Python314\python.exe", "-I", "-m", "focusforge.service.daemon"],
            "create_time": 21.0,
        },
        303: {
            "pid": 303,
            "ppid": 20,
            "name": "pythonw.exe",
            "exe": r"C:\Python314\pythonw.exe",
            "cmdline": [r"C:\Python314\pythonw.exe", r"C:\FocusForge\focusforge\ui\app.py"],
            "create_time": 22.0,
        },
        304: {
            "pid": 304,
            "ppid": 20,
            "name": "pythonw.exe",
            "exe": r"C:\Python314\pythonw.exe",
            "cmdline": [r"C:\Python314\pythonw.exe", "run_focusforge.py"],
            "create_time": 23.0,
        },
        305: {
            "pid": 305,
            "ppid": 20,
            "name": "pythonw.exe",
            "exe": r"C:\Python314\pythonw.exe",
            "cmdline": [r"C:\Python314\pythonw.exe", r"C:\Apps\start_service.pyw"],
            "create_time": 24.0,
        },
        # Unrelated Python scripts / -c invocations under explorer.exe MUST NOT be exempted
        401: {
            "pid": 401,
            "ppid": 20,
            "name": "pythonw.exe",
            "exe": r"C:\Python314\pythonw.exe",
            "cmdline": [r"C:\Python314\pythonw.exe", r"C:\Apps\distraction.py"],
            "create_time": 25.0,
        },
        402: {
            "pid": 402,
            "ppid": 20,
            "name": "python.exe",
            "exe": r"C:\Python314\python.exe",
            "cmdline": [r"C:\Python314\python.exe", "-c", "print(1)", "-m", "focusforge.ui.app"],
            "create_time": 26.0,
        },
        403: {
            "pid": 403,
            "ppid": 20,
            "name": "pythonw.exe",
            "exe": r"C:\Python314\pythonw.exe",
            "cmdline": [r"C:\Python314\pythonw.exe", "game.py", "-m", "focusforge.ui.app"],
            "create_time": 27.0,
        },
    }
    windows = [
        {"hwnd": 1001, "pid": 301, "visible": True, "minimized": False},
        {"hwnd": 1002, "pid": 302, "visible": True, "minimized": False},
        {"hwnd": 1003, "pid": 303, "visible": True, "minimized": False},
        {"hwnd": 1004, "pid": 304, "visible": True, "minimized": False},
        {"hwnd": 1005, "pid": 305, "visible": True, "minimized": False},
        {"hwnd": 2001, "pid": 401, "visible": True, "minimized": False},
        {"hwnd": 2002, "pid": 402, "visible": True, "minimized": False},
        {"hwnd": 2003, "pid": 403, "visible": True, "minimized": False},
    ]

    enforcer = AppEnforcer(
        allowed_apps=[_app("explorer.exe", allow_children=False)],
        app_enforcement_mode="FORCE_CLOSE",
        window_enumerator=lambda: windows,
        process_map=proc_map,
        minimize_fn=lambda hwnd: minimized.append(hwnd) or True,
        kill_fn=lambda pid: killed.append(pid) or True,
        self_pids={99999},
    )

    fc_summary = enforcer.enforce_once()
    assert fc_summary["protected"] == [301, 302, 303, 304, 305]
    assert fc_summary["killed"] == [401, 402, 403]
    assert killed == [401, 402, 403]
    assert fc_summary["minimized"] == []

    min_summary = enforcer.enforce_once(app_enforcement_mode="MINIMIZE")
    assert min_summary["protected"] == [301, 302, 303, 304, 305]
    assert min_summary["minimized"] == [2001, 2002, 2003]
    assert minimized == [2001, 2002, 2003]
    assert min_summary["killed"] == []


def test_build_psutil_snapshot_collects_cmdline_and_handles_missing_cmdline() -> None:
    fake_proc_ok = MagicMock()
    fake_proc_ok.info = {
        "pid": 123,
        "ppid": 1,
        "name": "pythonw.exe",
        "exe": r"C:\Python\pythonw.exe",
        "cmdline": [r"C:\Python\pythonw.exe", "-m", "focusforge.ui.app"],
        "create_time": 10.0,
    }
    fake_proc_denied_cmd = MagicMock()
    fake_proc_denied_cmd.info = {
        "pid": 456,
        "ppid": 1,
        "name": "svchost.exe",
        "exe": "",
        "cmdline": None,
        "create_time": 11.0,
    }
    with patch(
        "focusforge.service.app_enforcer.psutil.process_iter",
        return_value=[fake_proc_ok, fake_proc_denied_cmd],
    ):
        snap = _build_psutil_snapshot()
    assert snap[123]["cmdline"] == [r"C:\Python\pythonw.exe", "-m", "focusforge.ui.app"]
    assert snap[456]["cmdline"] == []
