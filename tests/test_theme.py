"""Theme QSS regression tests."""
from wifisec.ui.theme import THEMES, build_qss


def test_every_theme_styles_tabs():
    # Regression: QTabWidget was unstyled, so Windows drew white tabs
    # under the theme's near-white text and the labels were invisible.
    for theme_name in THEMES:
        qss = build_qss(theme_name)
        assert "QTabBar::tab" in qss
        assert "QTabBar::tab:selected" in qss
        assert "QTabWidget::pane" in qss
