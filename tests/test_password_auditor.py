from wifisec.core import password_auditor


def test_get_wifi_profiles_parses_french_profile_label(monkeypatch):
    output = """\
Profils sur l’interface Wi-Fi :
Profils utilisateur
-------------------
    Profil Tous les utilisateurs : Réseau partagé
"""
    monkeypatch.setattr(
        password_auditor.subprocess,
        "check_output",
        lambda *_args, **_kwargs: output.encode("utf-8"),
    )

    assert password_auditor.get_wifi_profiles() == [
        {"name": "Réseau partagé", "index": 1},
    ]


def test_get_wifi_profiles_does_not_use_a_shell(monkeypatch):
    calls = []

    def fake_check_output(command, **kwargs):
        calls.append((command, kwargs))
        return b"    All User Profile     : HomeNet\n"

    monkeypatch.setattr(
        password_auditor.subprocess, "check_output", fake_check_output
    )

    assert password_auditor.get_wifi_profiles() == [
        {"name": "HomeNet", "index": 1},
    ]
    assert calls == [
        (
            ["netsh", "wlan", "show", "profiles"],
            {"stderr": password_auditor.subprocess.STDOUT, "timeout": 10},
        ),
    ]


def test_get_wifi_password_passes_profile_name_as_single_argument(monkeypatch):
    calls = []
    malicious_name = 'Home" & calc.exe & echo "'

    def fake_check_output(command, **kwargs):
        calls.append((command, kwargs))
        return b"    Key Content            : secret123\r\n"

    monkeypatch.setattr(
        password_auditor.subprocess, "check_output", fake_check_output
    )

    assert password_auditor.get_wifi_password(malicious_name) == "secret123"
    assert calls == [
        (
            [
                "netsh",
                "wlan",
                "show",
                "profile",
                f"name={malicious_name}",
                "key=clear",
            ],
            {"stderr": password_auditor.subprocess.STDOUT, "timeout": 10},
        ),
    ]
