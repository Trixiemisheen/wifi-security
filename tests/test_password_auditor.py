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
