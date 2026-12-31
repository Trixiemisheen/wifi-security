import csv

from wifisec.core import password_auditor as pa
from wifisec.core.demo_data import DEMO_PROFILES
from wifisec.services.fix_it_guide import build_password_fix_it_guide


def test_common_password_scores_zero():
    for weak in ("12345678", "password", "qwerty123", "123456789"):
        result = pa.score_password(weak)
        assert result["score"] == 0, weak
        assert result["label"] == "Very weak"
        assert result["weaknesses"]


def test_short_and_simple_scores_low():
    assert pa.score_password("abc12345")["score"] <= 1
    assert pa.score_password("Sunshine1")["score"] <= 1


def test_ssid_and_date_are_flagged():
    result = pa.score_password("HomeNet2024", ssid="HomeNet")
    joined = " ".join(result["weaknesses"]).lower()
    assert "network name" in joined
    assert "date" in joined
    assert result["score"] <= 2


def test_router_brand_is_flagged():
    result = pa.score_password("tplink12345")
    assert any("brand" in w.lower() for w in result["weaknesses"])


def test_keyboard_walk_and_repeats_flagged():
    walk = pa.score_password("qwertyuiop")
    assert any("keyboard" in w.lower() for w in walk["weaknesses"])
    repeat = pa.score_password("aaaaaaaaaaaa")
    assert repeat["score"] == 0
    assert any("repeat" in w.lower() for w in repeat["weaknesses"])


def test_strong_password_scores_high():
    result = pa.score_password("Tr7!kQ9#mZ2$xL8p")
    assert result["score"] == 4
    assert result["label"] == "Excellent"
    assert result["weaknesses"] == []


def test_long_passphrase_scores_well():
    result = pa.score_password("cobalt-harbour-lantern-meadow-42")
    assert result["score"] >= 3


def test_empty_password():
    result = pa.score_password("")
    assert result["score"] == 0
    assert "no password" in " ".join(result["weaknesses"]).lower()


def test_audit_flags_reuse_and_never_returns_password():
    profiles = [
        {"name": "HomeNet", "password": "Sunshine2024!"},
        {"name": "HomeNet-5G", "password": "Sunshine2024!"},
        {"name": "Cafe", "password": "Tr7!kQ9#mZ2$xL8p"},
        {"name": "OpenNet", "password": ""},
    ]
    audit = pa.audit_profiles(profiles)
    by_name = {a["name"]: a for a in audit}
    assert by_name["HomeNet"]["reused_with"] == ["HomeNet-5G"]
    assert by_name["HomeNet-5G"]["reused_with"] == ["HomeNet"]
    assert by_name["Cafe"]["reused_with"] == []
    for entry in audit:
        assert "password" not in entry
    assert "Sunshine2024!" not in repr(audit)


def test_generated_passphrase_shape_and_strength():
    for _ in range(20):
        phrase = pa.generate_passphrase()
        parts = phrase.split("-")
        assert len(parts) == 6  # five words + number
        assert all(p.isalpha() and p.islower() for p in parts[:5])
        assert parts[5].isdigit()
        assert pa.score_password(phrase)["score"] >= 3


def test_anonymised_audit_export_has_no_password_or_ssid(tmp_path):
    profiles = [
        {"name": "SecretHomeSSID", "password": "Sunshine2024!"},
        {"name": "OtherSSID", "password": "12345678"},
    ]
    audit = pa.audit_profiles(profiles)
    path = tmp_path / "audit.csv"
    pa.export_audit_csv(audit, str(path), anonymize=True)
    text = path.read_text(encoding="utf-8")
    assert "Sunshine2024!" not in text
    assert "12345678" not in text
    assert "SecretHomeSSID" not in text
    assert "OtherSSID" not in text
    rows = list(csv.reader(text.splitlines()))
    assert rows[0][0] == "Network"
    assert len(rows) == 3


def test_named_audit_export_still_has_no_password(tmp_path):
    audit = pa.audit_profiles([{"name": "HomeNet", "password": "Sunshine2024!"}])
    path = tmp_path / "audit.csv"
    pa.export_audit_csv(audit, str(path), anonymize=False)
    text = path.read_text(encoding="utf-8")
    assert "HomeNet" in text
    assert "Sunshine2024!" not in text


def test_demo_profiles_are_fake_and_graded():
    audit = pa.audit_profiles(DEMO_PROFILES)
    scores = {a["score"] for a in audit}
    assert min(scores) == 0
    assert max(scores) >= 3
    assert any(a["reused_with"] for a in audit)


def test_password_fix_it_guide_steps():
    guide = build_password_fix_it_guide(score=0)
    text = " ".join(guide["steps"]).lower()
    assert "admin" in text
    assert "wpa3" in text or "wpa2" in text
    assert "reconnect" in text
    assert guide["priority"].lower().startswith("high")
    strong = build_password_fix_it_guide(score=4)
    assert not strong["priority"].lower().startswith("high")


def test_password_page_audit_masks_and_grades(qapp):
    from wifisec.ui.pages.password_page import PasswordPage

    page = PasswordPage()
    page.audit_mode = True
    page.on_results([dict(p) for p in DEMO_PROFILES])
    assert page.table.columnCount() == 5
    for row in range(page.table.rowCount()):
        assert page.table.item(row, 2).text() == "***"
        assert "/4)" in page.table.item(row, 3).text()
    page.table.setCurrentCell(3, 0)  # DemoOldRouter, 12345678
    page.show_detail()
    detail = page.detail_label.text()
    assert "Very weak" in detail
    assert "12345678" not in detail
    page.new_passphrase()
    assert page.passphrase_label.text().count("-") == 5
