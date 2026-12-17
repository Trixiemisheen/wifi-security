"""QSS themes."""

THEMES = {
    "dev_cyan": {
        "accent": "#55e6c1",
        "accent_hover": "#75f0d0",
        "bg": "#10151b",
        "panel": "#18212b",
        "panel_alt": "#1e2a36",
        "border": "#2b3947",
        "text": "#edf4f7",
        "muted": "#97a9b5",
        "success": "#55e6c1",
        "danger": "#ff8791",
    },
    "hacker_red": {
        "accent": "#ff6877",
        "accent_hover": "#ff8994",
        "bg": "#171316",
        "panel": "#241d22",
        "panel_alt": "#30252b",
        "border": "#45353d",
        "text": "#f4e9ec",
        "muted": "#b6a2a9",
        "success": "#75d9a7",
        "danger": "#ff8994",
    },
    "daylight": {
        "accent": "#0b7a5c",
        "accent_hover": "#0a6a50",
        "bg": "#f2f6f8",
        "panel": "#ffffff",
        "panel_alt": "#e7eef2",
        "border": "#c9d6de",
        "text": "#16232b",
        "muted": "#5a6d78",
        "success": "#0b7a5c",
        "danger": "#c23344",
    },
    "neon_sunset": {
        "accent": "#d69aff",
        "accent_hover": "#e0b3ff",
        "bg": "#15131b",
        "panel": "#211d2b",
        "panel_alt": "#2c2539",
        "border": "#3e3450",
        "text": "#f1eafa",
        "muted": "#afa1c3",
        "success": "#79d9b1",
        "danger": "#ff91b5",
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
        font-size: {font_size}px;
        selection-background-color: {t['accent']};
        selection-color: {t['bg']};
    }}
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
        background: {t['panel']};
        border-right: 1px solid {t['border']};
    }}
    QLabel#brand_mark {{
        background: {t['accent']};
        color: {t['bg']};
        border-radius: 12px;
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
    QListWidget#sidebar::item:hover {{
        background: {t['panel_alt']};
    }}
    QListWidget#sidebar::item:selected {{
        background: {t['panel_alt']};
        border: 1px solid {t['border']};
        color: {t['accent']};
        font-weight: 650;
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
        background: {t['panel']};
        color: {t['accent']};
        border: 1px solid {t['border']};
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
        border-radius: 8px;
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
    QFrame#health_card {{
        background: {t['panel']};
        border: 1px solid {t['border']};
        border-radius: 12px;
    }}
    QLabel#health_title {{
        font-size: 16px;
        font-weight: 750;
        color: {t['text']};
    }}
    QLabel#health_status {{
        color: {t['accent']};
        font-size: 11px;
        font-weight: 700;
    }}
    QFrame#health_metric {{
        background: {t['panel_alt']};
        border: 1px solid {t['border']};
        border-radius: 8px;
    }}
    QLabel#health_metric_value {{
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
