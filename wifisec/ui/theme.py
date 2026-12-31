"""QSS themes."""

THEMES = {
    "dev_cyan": {
        "accent": "#2dd4bf",
        "accent_hover": "#5eead4",
        "bg": "#0e141b",
        "panel": "#16202b",
        "panel_alt": "#1d2a38",
        "border": "#2a3a4a",
        "text": "#eef6f8",
        "muted": "#9db4c0",
        "success": "#34d399",
        "danger": "#fb7185",
        "sidebar": "#081018",
        "sidebar_alt": "#12242f",
        "sidebar_text": "#e6f4f1",
        "sidebar_muted": "#7fa3ad",
    },
    "hacker_red": {
        "accent": "#fb7185",
        "accent_hover": "#fda4af",
        "bg": "#171114",
        "panel": "#22181d",
        "panel_alt": "#2d2027",
        "border": "#43303a",
        "text": "#f7ecef",
        "muted": "#c0a7b0",
        "success": "#6ee7b7",
        "danger": "#fda4af",
        "sidebar": "#0f090c",
        "sidebar_alt": "#2a171f",
        "sidebar_text": "#fbeef1",
        "sidebar_muted": "#a98a94",
    },
    "daylight": {
        "accent": "#0f766e",
        "accent_hover": "#115e59",
        "bg": "#eef3f6",
        "panel": "#ffffff",
        "panel_alt": "#e2ecf1",
        "border": "#c3d3dc",
        "text": "#12242e",
        "muted": "#526a76",
        "success": "#047857",
        "danger": "#be123c",
        "sidebar": "#0f2a33",
        "sidebar_alt": "#1b414d",
        "sidebar_text": "#eef8f7",
        "sidebar_muted": "#9fc0c6",
    },
    "neon_sunset": {
        "accent": "#c084fc",
        "accent_hover": "#d8b4fe",
        "bg": "#14111c",
        "panel": "#201a2e",
        "panel_alt": "#2b223d",
        "border": "#403354",
        "text": "#f3edfb",
        "muted": "#b7a8cc",
        "success": "#6ee7b7",
        "danger": "#f9a8d4",
        "sidebar": "#0b0813",
        "sidebar_alt": "#241738",
        "sidebar_text": "#f5efff",
        "sidebar_muted": "#a892c4",
    },
}

PADDING = {"comfortable": "10px", "compact": "6px"}

THEME_LABELS = {
    "system": "Follow system",
    "dev_cyan": "Dev Cyan (dark)",
    "daylight": "Daylight (light)",
    "hacker_red": "Crimson (dark)",
    "neon_sunset": "Neon Sunset (dark)",
}


def resolve_theme(theme_name):
    """Map the 'system' choice to a concrete theme using the OS palette."""
    if theme_name != "system":
        return theme_name if theme_name in THEMES else "dev_cyan"
    try:
        from PySide6.QtGui import QGuiApplication, QPalette

        app = QGuiApplication.instance()
        if app is not None:
            window = app.palette().color(QPalette.Window)
            return "daylight" if window.lightness() > 128 else "dev_cyan"
    except Exception:  # pragma: no cover - palette unavailable
        pass
    return "dev_cyan"


def build_qss(theme_name="dev_cyan", density="comfortable", font_size=13):
    t = THEMES[resolve_theme(theme_name)]
    p = PADDING.get(density, PADDING["comfortable"])
    try:
        font_size = max(11, min(17, int(font_size)))
    except (TypeError, ValueError):
        font_size = 13
    return f"""
    QWidget {{
        background: {t['bg']};
        color: {t['text']};
        font-family: "Segoe UI Variable Text", "Segoe UI", Inter, Roboto,
            "Helvetica Neue", Arial, sans-serif;
        font-size: {font_size}px;
        selection-background-color: {t['accent']};
        selection-color: {t['bg']};
    }}
    QLabel {{ background: transparent; }}
    QLabel#eyebrow {{
        color: {t['accent']};
        font-size: 10px;
        font-weight: 700;
        letter-spacing: 1px;
    }}
    QLabel#muted_text {{ color: {t['muted']}; }}
    QLabel#page_subtitle {{
        color: {t['muted']};
        font-size: 12px;
        margin-bottom: 4px;
    }}
    QLabel#empty_state {{
        color: {t['muted']};
        font-size: 12px;
        padding: 6px 2px;
    }}
    QLabel#tool_available {{ color: {t['success']}; }}
    QLabel#tool_missing {{ color: {t['danger']}; }}
    QWidget#navigation_panel {{
        background: {t['sidebar']};
        color: {t['sidebar_text']};
        border-right: 1px solid {t['sidebar_alt']};
    }}
    QWidget#navigation_panel QLabel {{
        background: transparent;
        color: {t['sidebar_text']};
    }}
    QWidget#navigation_panel QLabel#eyebrow {{
        color: {t['sidebar_muted']};
    }}
    QWidget#brand_copy {{ background: transparent; }}
    QLabel#brand_mark {{
        background: {t['accent']};
        color: {t['sidebar']};
        border-radius: 13px;
        font-size: 19px;
        font-weight: 800;
    }}
    QListWidget#sidebar {{
        background: transparent;
        border: none;
        outline: none;
        font-size: 13px;
        padding: 4px 0;
    }}
    QListWidget#sidebar::item {{
        background: transparent;
        border: 1px solid transparent;
        border-radius: 9px;
        min-height: 38px;
        padding: 4px 9px;
        margin: 2px 3px;
    }}
    QListWidget#sidebar::item {{
        color: {t['sidebar_text']};
    }}
    QListWidget#sidebar::item:hover {{
        background: {t['sidebar_alt']};
    }}
    QListWidget#sidebar::item:selected {{
        background: {t['accent']};
        border: 1px solid {t['accent']};
        color: {t['sidebar']};
        font-weight: 700;
    }}
    QWidget#workspace_header {{
        background: {t['bg']};
        border-bottom: 1px solid {t['border']};
    }}
    QLabel#page_context {{
        color: {t['muted']};
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#privacy_badge {{
        background: {t['sidebar_alt']};
        color: {t['sidebar_text']};
        border: 1px solid {t['sidebar_alt']};
        border-radius: 12px;
        font-size: 11px;
        font-weight: 700;
        padding: 7px 12px;
    }}
    QStackedWidget#page_stack {{
        background: {t['bg']};
    }}
    QScrollArea#dashboard_scroll, QWidget#dashboard_content {{
        background: {t['bg']};
        border: none;
    }}
    QPushButton {{
        background: {t['panel_alt']};
        border: 1px solid {t['border']};
        border-radius: 10px;
        padding: {p} 14px;
        font-weight: 600;
    }}
    QPushButton:hover {{
        background: {t['panel']};
        border-color: {t['accent']};
    }}
    QPushButton:pressed {{
        background: {t['accent']};
        color: {t['bg']};
    }}
    QPushButton:disabled {{
        border-color: {t['border']};
        color: {t['muted']};
    }}
    QPushButton[variant="primary"] {{
        background: {t['accent']};
        border-color: {t['accent']};
        color: {t['bg']};
        font-weight: 700;
    }}
    QPushButton[variant="primary"]:hover {{
        background: {t['accent_hover']};
        border-color: {t['accent_hover']};
    }}
    QLineEdit, QComboBox, QSpinBox {{
        background: {t['panel']};
        border: 1px solid {t['border']};
        border-radius: 7px;
        padding: {p};
        selection-background-color: {t['accent']};
    }}
    QLineEdit:focus, QComboBox:focus, QSpinBox:focus,
    QPlainTextEdit:focus, QTableWidget:focus {{
        border: 1px solid {t['accent']};
    }}
    QComboBox QAbstractItemView {{
        background: {t['panel']};
        border: 1px solid {t['border']};
        selection-background-color: {t['panel_alt']};
    }}
    QCheckBox {{ spacing: 8px; }}
    QCheckBox::indicator {{
        width: 16px;
        height: 16px;
        border: 1px solid {t['border']};
        border-radius: 4px;
        background: {t['panel']};
    }}
    QCheckBox::indicator:checked {{
        background: {t['accent']};
        border-color: {t['accent']};
    }}
    QGroupBox {{
        background: {t['panel']};
        border: 1px solid {t['border']};
        border-radius: 12px;
        margin-top: 13px;
        padding: 15px 12px 12px;
        font-weight: 700;
    }}
    QGroupBox::title {{
        subcontrol-origin: margin;
        left: 12px;
        padding: 0 6px;
        color: {t['accent']};
    }}
    QTableWidget {{
        background: {t['panel']};
        alternate-background-color: {t['panel_alt']};
        gridline-color: {t['border']};
        border: 1px solid {t['border']};
        border-radius: 9px;
        selection-background-color: {t['panel_alt']};
        selection-color: {t['text']};
    }}
    QHeaderView::section {{
        background: {t['panel_alt']};
        color: {t['muted']};
        border: none;
        border-bottom: 1px solid {t['border']};
        padding: {p};
        font-weight: 700;
    }}
    QTableCornerButton::section {{
        background: {t['panel_alt']};
        border: none;
    }}
    QTabWidget::pane {{
        background: {t['panel']};
        border: 1px solid {t['border']};
        border-radius: 9px;
        top: -1px;
    }}
    QTabBar::tab {{
        background: {t['panel_alt']};
        color: {t['muted']};
        border: 1px solid {t['border']};
        border-bottom: none;
        border-top-left-radius: 8px;
        border-top-right-radius: 8px;
        padding: {p} 14px;
        margin-right: 2px;
        font-weight: 600;
    }}
    QTabBar::tab:hover {{
        color: {t['text']};
    }}
    QTabBar::tab:selected {{
        background: {t['panel']};
        color: {t['accent']};
        border-bottom: 2px solid {t['accent']};
    }}
    QPlainTextEdit {{
        background: {t['panel']};
        border: 1px solid {t['border']};
        border-radius: 8px;
        font-family: Consolas, monospace;
    }}
    QScrollBar:vertical {{
        background: transparent;
        width: 10px;
        margin: 2px;
    }}
    QScrollBar::handle:vertical {{
        background: {t['border']};
        border-radius: 4px;
        min-height: 24px;
    }}
    QScrollBar::handle:vertical:hover {{ background: {t['muted']}; }}
    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
        height: 0;
    }}
    QLabel#banner {{
        background: {t['panel_alt']};
        color: {t['accent']};
        border: 1px solid {t['border']};
        border-radius: 8px;
        padding: {p};
    }}
    QLabel#page_title {{
        font-size: 22px;
        font-weight: 750;
        color: {t['text']};
        padding-bottom: 6px;
    }}
    QFrame#dashboard_hero {{
        background: {t['panel_alt']};
        border: 1px solid {t['border']};
        border-left: 4px solid {t['accent']};
        border-radius: 12px;
    }}
    QLabel#hero_title {{
        font-size: 22px;
        font-weight: 750;
        color: {t['text']};
    }}
    QLabel#hero_copy {{ color: {t['muted']}; }}
    QFrame#health_card, QFrame#ping_card {{
        background: {t['panel']};
        border: 1px solid {t['border']};
        border-radius: 12px;
    }}
    QLabel#health_title, QLabel#ping_title {{
        font-size: 16px;
        font-weight: 750;
        color: {t['text']};
    }}
    QLabel#health_status {{
        color: {t['accent']};
        font-size: 11px;
        font-weight: 700;
    }}
    QFrame#health_metric, QFrame#ping_metric {{
        background: {t['panel_alt']};
        border: 1px solid {t['border']};
        border-radius: 8px;
    }}
    QLabel#health_metric_value, QLabel#ping_metric_value {{
        color: {t['text']};
        font-size: 15px;
        font-weight: 700;
    }}
    QLabel#health_advice {{
        color: {t['muted']};
        background: {t['panel_alt']};
        border-radius: 7px;
        padding: 8px;
    }}
    QStatusBar {{
        background: {t['panel']};
        color: {t['muted']};
        border-top: 1px solid {t['border']};
    }}
    """
