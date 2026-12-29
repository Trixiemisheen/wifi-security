import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from wifisec.ui.pages.cracker_page import CrackerPage


def test_cracker_page_explains_hash_file_and_wordlist():
    app = QApplication.instance() or QApplication([])
    page = CrackerPage()

    help_text = page.help_text.text().lower()
    assert "hash file is the target" in help_text
    assert "fingerprint" in help_text
    assert "authorised" in help_text
    assert "wordlist is the guesses" in help_text
    assert "compares" in help_text
    assert page.help_text.wordWrap()
    assert "fingerprint" in page.hash_edit.toolTip().lower()
    assert "guesses" in page.word_edit.toolTip().lower()

    page.close()
    del app
