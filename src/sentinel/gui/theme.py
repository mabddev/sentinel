"""Centralized Qt stylesheet theme for SENTINEL.

Designed for a calm, native desktop forensic workstation:
- No gradients, blur, animations, or web-style chrome (low-resource compliant).
- Semantic statuses always pair text labels with color (never color alone).
- Supports ``system``, ``light``, and ``dark`` modes.
"""

from __future__ import annotations

from pathlib import Path

from PySide6.QtGui import QFont, QFontDatabase
from PySide6.QtWidgets import QApplication

_ASSETS = (Path(__file__).parent / "assets").as_posix()

DARK_TOKENS = {
    "window": "#14181F",
    "surface": "#1B212B",
    "surface_alt": "#212836",
    "sidebar": "#10141A",
    "border": "#2A3240",
    "text": "#E6EAF0",
    "text_muted": "#8E99AB",
    "accent": "#3B82F6",
    "accent_hover": "#2563EB",
    "accent_soft": "#1E3A5F",
    "ok": "#22C55E",
    "warn": "#EAB308",
    "danger": "#DC2626",
    "danger_hover": "#B91C1C",
    "danger_soft": "#3B1B1D",
}

LIGHT_TOKENS = {
    "window": "#F3F5F8",
    "surface": "#FFFFFF",
    "surface_alt": "#F7F9FC",
    "sidebar": "#E8ECF2",
    "border": "#D0D7E2",
    "text": "#18202B",
    "text_muted": "#5A6577",
    "accent": "#2563EB",
    "accent_hover": "#1D4ED8",
    "accent_soft": "#DBEAFE",
    "ok": "#15803D",
    "warn": "#A16207",
    "danger": "#DC2626",
    "danger_hover": "#B91C1C",
    "danger_soft": "#FEE2E2",
}


def build_stylesheet(theme: str) -> str:
    """Return a clean QSS stylesheet for ``theme`` (``system``, ``light``, ``dark``)."""
    mode = (theme or "system").lower()
    if mode == "system":
        return """
        QFrame#sidebar { border-right: 1px solid palette(mid); }
        QLabel#pageTitle { font-size: 20px; font-weight: 600; }
        QLabel#pageSubtitle { color: palette(placeholder-text); font-size: 12px; }
        QLabel#storySummary { font-size: 14px; font-weight: 600; }
        QLabel#metricValue { font-size: 22px; font-weight: 600; }
        QLabel#metricLabel { font-size: 11px; color: palette(placeholder-text); }
        QLabel#brandTitle { font-size: 17px; font-weight: 700; letter-spacing: 2px; }
        QLabel#brandMeta { font-size: 11px; color: palette(placeholder-text); }
        QPushButton#dangerButton {
            background-color: #DC2626;
            color: #FFFFFF;
            border: 1px solid #B91C1C;
            border-radius: 4px;
            padding: 6px 14px;
            font-weight: 600;
        }
        QPushButton#dangerButton:hover { background-color: #B91C1C; }
        QPushButton#dangerButton:disabled { background-color: #9CA3AF; border-color: #9CA3AF; }
        QFrame#noticeBanner {
            border: 1px solid palette(mid);
            border-radius: 4px;
            padding: 6px 10px;
        }
        QFrame#metricTile {
            border: 1px solid palette(mid);
            border-radius: 4px;
        }
        """

    mode = "dark" if mode == "dark" else "light"
    t = DARK_TOKENS if mode == "dark" else LIGHT_TOKENS
    return f"""
    QMainWindow, QWidget {{
        background-color: {t["window"]};
        color: {t["text"]};
    }}
    QFrame#sidebar {{
        background-color: {t["sidebar"]};
        border-right: 1px solid {t["border"]};
    }}
    QLabel#brandTitle {{
        background-color: transparent;
        color: {t["text"]};
        font-size: 17px;
        font-weight: 700;
        letter-spacing: 2px;
    }}
    QLabel#brandMeta {{
        background-color: transparent;
        color: {t["text_muted"]};
        font-size: 11px;
    }}
    QFrame#sidebar QListWidget {{
        background-color: transparent;
        border: none;
        outline: 0;
        font-size: 13px;
    }}
    QFrame#sidebar QListWidget::item {{
        padding: 8px 12px;
        border-radius: 4px;
        color: {t["text"]};
    }}
    QFrame#sidebar QListWidget::item:hover {{
        background-color: {t["surface_alt"]};
    }}
    QFrame#sidebar QListWidget::item:selected {{
        background-color: {t["accent_soft"]};
        color: {t["accent"]};
        font-weight: 600;
    }}
    QLabel {{
        background-color: transparent;
    }}
    QLabel#pageTitle {{
        font-size: 20px;
        font-weight: 600;
        color: {t["text"]};
    }}
    QLabel#pageSubtitle {{
        font-size: 12px;
        color: {t["text_muted"]};
    }}
    QFrame#metricTile {{
        background-color: {t["surface"]};
        border: 1px solid {t["border"]};
        border-radius: 4px;
    }}
    QLabel#storySummary {{
        font-size: 14px;
        font-weight: 600;
    }}
    QLabel#metricValue {{
        font-size: 22px;
        font-weight: 600;
        color: {t["text"]};
    }}
    QLabel#metricLabel {{
        font-size: 11px;
        color: {t["text_muted"]};
    }}
    QFrame#noticeBanner {{
        background-color: {t["surface"]};
        border: 1px solid {t["border"]};
        border-left: 3px solid {t["accent"]};
        border-radius: 4px;
    }}
    QFrame#noticeBanner[kind="warn"] {{
        border-left: 3px solid {t["warn"]};
    }}
    QFrame#noticeBanner[kind="danger"] {{
        background-color: {t["danger_soft"]};
        border-left: 3px solid {t["danger"]};
    }}
    QFrame#noticeBanner[kind="ok"] {{
        border-left: 3px solid {t["ok"]};
    }}
    QGroupBox {{
        background-color: {t["surface"]};
        border: 1px solid {t["border"]};
        border-radius: 4px;
        margin-top: 10px;
        padding: 12px 10px 10px 10px;
        font-weight: 600;
    }}
    QGroupBox::title {{
        subcontrol-origin: margin;
        left: 10px;
        padding: 0 4px;
        color: {t["text"]};
    }}
    QLineEdit, QTextEdit, QPlainTextEdit, QComboBox, QSpinBox {{
        background-color: {t["surface"]};
        color: {t["text"]};
        border: 1px solid {t["border"]};
        border-radius: 4px;
        padding: 5px 8px;
        selection-background-color: {t["accent"]};
        selection-color: #FFFFFF;
    }}
    QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus, QComboBox:focus, QSpinBox:focus {{
        border: 1px solid {t["accent"]};
    }}
    QComboBox QAbstractItemView {{
        background-color: {t["surface"]};
        color: {t["text"]};
        border: 1px solid {t["border"]};
        selection-background-color: {t["accent_soft"]};
        selection-color: {t["accent"]};
    }}
    QPushButton {{
        background-color: {t["surface_alt"]};
        color: {t["text"]};
        border: 1px solid {t["border"]};
        border-radius: 4px;
        padding: 6px 12px;
    }}
    QPushButton:hover {{
        border-color: {t["accent"]};
    }}
    QPushButton:disabled {{
        color: {t["text_muted"]};
    }}
    QPushButton#primaryButton {{
        background-color: {t["accent"]};
        color: #FFFFFF;
        border: 1px solid {t["accent"]};
        font-weight: 600;
    }}
    QPushButton#primaryButton:hover {{
        background-color: {t["accent_hover"]};
        border-color: {t["accent_hover"]};
    }}
    QPushButton#primaryButton:disabled {{
        background-color: {t["border"]};
        border-color: {t["border"]};
        color: {t["text_muted"]};
    }}
    QPushButton#dangerButton {{
        background-color: {t["danger"]};
        color: #FFFFFF;
        border: 1px solid {t["danger"]};
        font-weight: 600;
    }}
    QPushButton#dangerButton:hover {{
        background-color: {t["danger_hover"]};
        border-color: {t["danger_hover"]};
    }}
    QPushButton#dangerButton:disabled {{
        background-color: {t["border"]};
        border-color: {t["border"]};
        color: {t["text_muted"]};
    }}
    QTableView, QTableWidget, QListWidget {{
        background-color: {t["surface"]};
        alternate-background-color: {t["surface_alt"]};
        color: {t["text"]};
        border: 1px solid {t["border"]};
        gridline-color: {t["border"]};
        border-radius: 4px;
        selection-background-color: {t["accent"]};
        selection-color: #FFFFFF;
    }}
    QHeaderView::section {{
        background-color: {t["surface_alt"]};
        color: {t["text_muted"]};
        border: none;
        border-right: 1px solid {t["border"]};
        border-bottom: 1px solid {t["border"]};
        padding: 5px 8px;
        font-weight: 600;
    }}
    QTabWidget::pane {{
        border: 1px solid {t["border"]};
        background-color: {t["surface"]};
        border-radius: 4px;
    }}
    QTabBar::tab {{
        background-color: {t["surface_alt"]};
        color: {t["text_muted"]};
        border: 1px solid {t["border"]};
        border-bottom: none;
        padding: 6px 14px;
        margin-right: 2px;
        border-top-left-radius: 4px;
        border-top-right-radius: 4px;
    }}
    QTabBar::tab:selected {{
        background-color: {t["surface"]};
        color: {t["text"]};
        font-weight: 600;
    }}
    QCheckBox {{
        background-color: transparent;
        spacing: 6px;
    }}
    QCheckBox::indicator {{
        width: 14px;
        height: 14px;
        border: 1px solid {t["text_muted"]};
        border-radius: 3px;
        background-color: {t["surface"]};
    }}
    QCheckBox::indicator:hover, QCheckBox::indicator:focus {{
        border-color: {t["accent"]};
    }}
    QCheckBox::indicator:checked {{
        background-color: {t["accent"]};
        border-color: {t["accent"]};
        image: url("{_ASSETS}/check.png");
    }}
    QCheckBox:focus {{
        color: {t["accent"]};
    }}
    QComboBox::drop-down {{
        border: none;
        width: 22px;
    }}
    QComboBox::down-arrow, QSpinBox::down-arrow {{
        image: url("{_ASSETS}/down-{mode}.png");
        width: 12px;
        height: 12px;
    }}
    QSpinBox::up-arrow {{
        image: url("{_ASSETS}/up-{mode}.png");
        width: 12px;
        height: 12px;
    }}
    QSpinBox {{
        padding-right: 22px;
    }}
    QSpinBox::up-button, QSpinBox::down-button {{
        subcontrol-origin: border;
        width: 20px;
        border: none;
    }}
    QSpinBox::up-button {{ subcontrol-position: top right; }}
    QSpinBox::down-button {{ subcontrol-position: bottom right; }}
    QScrollBar {{
        background-color: transparent;
        border: none;
    }}
    QScrollBar:vertical {{ width: 12px; }}
    QScrollBar:horizontal {{ height: 12px; }}
    QScrollBar::handle {{
        background-color: {t["border"]};
        border-radius: 4px;
        margin: 2px;
    }}
    QScrollBar::handle:hover {{ background-color: {t["text_muted"]}; }}
    QScrollBar::handle:vertical {{ min-height: 28px; }}
    QScrollBar::handle:horizontal {{ min-width: 28px; }}
    QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
    QScrollBar::add-page, QScrollBar::sub-page {{ background-color: transparent; }}
    QStatusBar {{
        background-color: {t["sidebar"]};
        border-top: 1px solid {t["border"]};
        color: {t["text_muted"]};
        font-size: 11px;
    }}
    QSplitter::handle {{
        background-color: {t["border"]};
    }}
    QScrollArea {{
        border: none;
        background-color: transparent;
    }}
    """


def apply_theme(theme: str, app: QApplication | None = None) -> None:
    """Apply ``theme`` stylesheet to the active ``QApplication``."""
    target = app or QApplication.instance()
    if target is None:
        return
    target.setStyleSheet(build_stylesheet(theme))


def make_mono_font(point_size: int | None = None) -> QFont:
    """Return the system fixed-width font for hashes, diffs, logs, and commands."""
    font = QFontDatabase.systemFont(QFontDatabase.FixedFont)
    if point_size is not None:
        font.setPointSize(point_size)
    return font
