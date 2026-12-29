"""Attack stories, charts, opening files, and removing them again."""

from __future__ import annotations

import pytest
from PySide6.QtCore import QPoint, Qt

from sentinel.core.config import ConfigService
from sentinel.core.database import get_connection, init_database
from sentinel.gui.charts import RankChart, TimeChart, _round_step
from sentinel.models.finding import Finding
from sentinel.modules.correlation.story import build_stories
from sentinel.modules.detection.demo import write_demo_evidence


def _finding(number: int, minute: int, technique: str, *, ip=None, host="web1", file="a.log", **observed) -> Finding:
    return Finding(
        finding_id=f"f{number}", category="c", severity=observed.pop("severity", "high"), confidence="high", title=f"T{number}",
        explanation="", observed_data={"mitre_technique": technique, **observed}, source_file=file, source_ip=ip, hostname=host,
        timestamp=f"2026-01-01T{minute // 60:02d}:{minute % 60:02d}:00+00:00",
    )


def test_story_joins_a_break_in_with_what_followed():
    findings = [
        _finding(4, 20, "T1070.001"), _finding(1, 0, "T1110.001", ip="203.0.113.9"), _finding(2, 5, "T1078", ip="203.0.113.9"),
        _finding(3, 10, "T1136"), _finding(5, 12, "T1059", host="other"), _finding(6, 1, "T1046", ip="198.51.100.1", file="b.log"),
    ]
    [story] = build_stories(findings)
    assert [s.finding.finding_id for s in story.steps] == ["f1", "f2", "f3", "f4"]
    assert story.summary == (
        "203.0.113.9 guessed passwords, got in, made sure to stay in, then covered their tracks, over 20 minutes."
    )


def test_story_follows_an_attacked_computer_and_skips_the_rest():
    scan = _finding(1, 0, "T1046", ip="203.0.113.9", destination_ip="10.0.0.5")
    beacon = _finding(2, 30, "T1071", ip="10.0.0.5", destination_ip="198.51.100.7")
    assert len(build_stories([scan, beacon])[0].steps) == 2
    late = _finding(3, 0, "T1071", ip="10.0.0.5")
    late.timestamp = "2026-02-01T00:00:00+00:00"
    assert build_stories([scan, late]) == []
    beacon.status = "dismissed"
    assert build_stories([scan, beacon]) == []


def test_charts(qtbot):
    chart = TimeChart("none")
    qtbot.addWidget(chart)
    chart.resize(420, 170)
    chart.set_findings([("2026-01-01T00:00:00+00:00", "high"), ("2026-01-01T00:00:30Z", "low"), ("2026-01-01T05:00:00+00:00", "high"), ("x", "high")])
    values = [v for _label, v in chart.values()]
    assert sum(values) == 3 and values[0] == 2 and len(values) <= 24
    chart.set_findings([(f"{year}-01-01T00:00:00+00:00", "high") for year in range(1970, 2030)])
    assert sum(v for _l, v in chart.values()) == 60 and len(chart.values()) <= 24
    chart.grab()
    chart.set_findings([])
    chart.grab()
    assert [_round_step(n) for n in (1, 4, 5, 30, 900)] == [1, 1, 2, 10, 500]

    rank = RankChart("none")
    qtbot.addWidget(rank)
    rank.resize(320, 170)
    rank.set_counts([("203.0.113.9", 7, "tip"), ("2001:db8::1", 2, "tip")])
    rank.show()
    rank.grab()
    chosen = []
    rank.activated.connect(chosen.append)
    rank.setFocus()
    qtbot.keyClick(rank, Qt.Key_Down)
    qtbot.keyClick(rank, Qt.Key_Return)
    qtbot.mouseMove(rank, QPoint(100, 6 + 28 + 10))
    qtbot.mouseClick(rank, Qt.LeftButton, pos=QPoint(100, 6 + 28 + 10))
    assert chosen[0] == "203.0.113.9"


@pytest.fixture
def window(qtbot, tmp_path):
    from sentinel.gui.main_window import MainWindow

    db = tmp_path / "s.db"
    init_database(db)
    config = ConfigService(tmp_path / "settings.json")
    config.settings.database_path = str(db)
    w = MainWindow(config)
    qtbot.addWidget(w)
    yield w
    w.close()


def test_open_several_files_then_review_and_remove(window, qtbot, tmp_path):
    assert window.dashboard.start_box.isVisibleTo(window.dashboard) and not window.dashboard.charts.isVisibleTo(window.dashboard)
    logs, capture = write_demo_evidence(tmp_path / "files")
    window.open_files([*logs, capture, tmp_path / "missing.log"])
    qtbot.waitUntil(lambda: window.sidebar.current_key() == "detections", timeout=20000)
    assert window.log_viewer.evidence_table.rowCount() == 2 and window.network_panel.saved_table.rowCount() == 1
    assert not window.dashboard.start_box.isVisibleTo(window.dashboard)
    assert window.dashboard.time_chart.values() and window.dashboard.rank_chart.values()

    stories = window.investigations_panel
    assert "got in" in stories.story_summary.text() and stories.story_view.grab()
    stories.story_view.step_chosen.emit(stories._stories[0].steps[0].finding.finding_id)
    assert window.detections_panel.current_finding()["finding_id"] == stories._stories[0].steps[0].finding.finding_id
    assert "got in" in window.ai_panel._workspace.read("attack_stories", {})
    window.dashboard.address_chosen.emit("203.0.113.66")
    assert window.detections_panel.search.text() == "203.0.113.66"

    before = len(window.detection.list_findings())
    window.detection.remove_evidence(window.log_viewer._evidence_ids[0])
    assert len(window.detection.list_findings()) < before


def test_single_file_offers_its_findings_and_search_covers_everything(window, qtbot, tmp_path, monkeypatch):
    monkeypatch.setattr("sentinel.gui.logs.log_viewer.PAGE", 10)
    path = tmp_path / "auth.log"
    path.write_text(
        "Jan  1 00:00:00 h bash[1]: root ran: history -c\n"
        + "".join(f"Jan  2 00:00:{i:02d} h app[1]: message {i}\n" for i in range(40)), encoding="utf-8",
    )
    window.open_files([path])
    viewer = window.log_viewer
    qtbot.waitUntil(lambda: viewer.evidence_table.rowCount() == 1 and not viewer.current_task, timeout=10000)
    assert window.sidebar.current_key() == "logs" and viewer.model.rowCount() == 10 and "41 events" in viewer.status.text()
    viewer.search.setText("history")
    qtbot.waitUntil(lambda: viewer.model.rowCount() == 1, timeout=5000)
    assert viewer.banner.action_btn.text() == "Show findings"
    viewer.banner.action_btn.click()
    assert window.sidebar.current_key() == "detections"
    with get_connection(window.detection.db_path) as conn:
        assert conn.execute("SELECT status FROM evidence").fetchone()[0] == "imported"


def test_cancelled_import_unlocks_the_page(window, qtbot, tmp_path):
    path = tmp_path / "big.log"
    path.write_text("Jan  1 00:00:00 h app[1]: message\n" * 60000, encoding="utf-8")
    viewer = window.log_viewer
    viewer.import_file(path)
    viewer._cancel_import()
    qtbot.waitUntil(lambda: not viewer.current_task, timeout=10000)
    assert viewer.import_btn.isEnabled() and viewer.evidence_table.rowCount() == 0


def test_own_finding_and_report(qapp, tmp_path):
    from sentinel.core.database import init_database
    from sentinel.gui.detections_panel import DetectionsPanel
    from sentinel.gui.investigations_panel import InvestigationsPanel
    from sentinel.gui.rule_dialogs import FindingDialog
    from sentinel.modules.detection import DetectionService

    db = tmp_path / "s.db"
    init_database(db)
    detections = DetectionsPanel(DetectionService(db))
    dialog = FindingDialog()
    assert dialog.problem()
    dialog.title_edit.setText("USB stick found")
    dialog.address_edit.setText("10.0.0.5")
    detections.add_finding(dialog.finding())
    assert detections.current_finding()["title"] == "USB stick found"
    investigations = InvestigationsPanel(db)
    for kind in ("json", "html"):
        path = investigations.export_report(tmp_path / f"my.{kind}", kind)
        assert path.name == f"my.{kind}" and "USB stick found" in path.read_text(encoding="utf-8")
    for widget in (dialog, detections, investigations):
        widget.close()
        widget.deleteLater()
    qapp.processEvents()
