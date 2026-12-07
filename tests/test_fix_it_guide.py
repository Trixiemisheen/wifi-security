import pytest

from wifisec.services.fix_it_guide import build_fix_it_guide


@pytest.mark.parametrize(
    ("encryption", "priority", "step_text"),
    [
        ("OPEN", "High priority", "WPA3-Personal"),
        ("WEP", "High priority", "legacy"),
        ("WPA", "High priority", "legacy"),
        ("WPA2", "Good baseline", "AES/CCMP"),
        ("WPA2/WPA3 Transition", "Compatibility mode", "WPA3-Personal only"),
        ("WPA3", "Strong baseline", "firmware"),
        ("UNKNOWN", "Verify", "router"),
    ],
)
def test_fix_it_guide_tailors_manual_steps(encryption, priority, step_text):
    guide = build_fix_it_guide({"Encryption": encryption})

    assert priority in guide["priority"]
    assert any(step_text.lower() in step.lower() for step in guide["steps"])
    assert any("guest network" in step.lower() for step in guide["steps"])
    assert any("another scan" in step.lower() for step in guide["steps"])


def test_fix_it_guide_never_claims_to_change_router_settings():
    secret = "do-not-export-this"
    guide = build_fix_it_guide({"Encryption": "OPEN", "password": secret})

    assert guide["mode"] == "OPEN"
    assert any("official admin interface" in step for step in guide["steps"])
    assert secret not in repr(guide)
