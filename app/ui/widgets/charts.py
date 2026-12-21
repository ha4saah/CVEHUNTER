"""Crisp custom QPainter vector charts, logo, icons, and CVSS gauge widgets."""

from __future__ import annotations

import math

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import (
    QColor,
    QFont,
    QIcon,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
)
from PySide6.QtWidgets import QWidget


def make_sidebar_icon(kind: str, color: str = "#94A3B8", size: int = 18) -> QIcon:
    """Render minimal geometric vector icons via QPainter (consistent across Windows/Kali)."""
    pm = QPixmap(size * 2, size * 2)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    s = float(size * 2)
    pen = QPen(QColor(color), 2.4, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)

    if kind == "dashboard":
        p.drawRoundedRect(QRectF(s * 0.14, s * 0.14, s * 0.30, s * 0.34), 3, 3)
        p.drawRoundedRect(QRectF(s * 0.54, s * 0.14, s * 0.32, s * 0.22), 3, 3)
        p.drawRoundedRect(QRectF(s * 0.54, s * 0.46, s * 0.32, s * 0.40), 3, 3)
        p.drawRoundedRect(QRectF(s * 0.14, s * 0.58, s * 0.30, s * 0.28), 3, 3)
    elif kind == "intel":
        path = QPainterPath()
        path.moveTo(s * 0.5, s * 0.12)
        path.lineTo(s * 0.84, s * 0.26)
        path.lineTo(s * 0.80, s * 0.60)
        path.quadTo(s * 0.72, s * 0.80, s * 0.5, s * 0.90)
        path.quadTo(s * 0.28, s * 0.80, s * 0.20, s * 0.60)
        path.lineTo(s * 0.16, s * 0.26)
        path.closeSubpath()
        p.drawPath(path)
        p.drawLine(QPointF(s * 0.5, s * 0.34), QPointF(s * 0.5, s * 0.56))
        p.drawPoint(QPointF(s * 0.5, s * 0.68))
    elif kind == "search":
        p.drawEllipse(QRectF(s * 0.16, s * 0.16, s * 0.48, s * 0.48))
        p.drawLine(QPointF(s * 0.59, s * 0.59), QPointF(s * 0.84, s * 0.84))
    elif kind == "assessment":
        p.drawRoundedRect(QRectF(s * 0.16, s * 0.18, s * 0.68, s * 0.68), 4, 4)
        p.drawLine(QPointF(s * 0.30, s * 0.40), QPointF(s * 0.70, s * 0.40))
        p.drawLine(QPointF(s * 0.30, s * 0.56), QPointF(s * 0.58, s * 0.56))
        p.drawLine(QPointF(s * 0.30, s * 0.72), QPointF(s * 0.64, s * 0.72))
    elif kind == "verify":
        p.drawRoundedRect(QRectF(s * 0.16, s * 0.20, s * 0.68, s * 0.60), 4, 4)
        p.drawLine(QPointF(s * 0.32, s * 0.52), QPointF(s * 0.46, s * 0.65))
        p.drawLine(QPointF(s * 0.46, s * 0.65), QPointF(s * 0.70, s * 0.36))
    elif kind == "cvss":
        p.drawArc(QRectF(s * 0.14, s * 0.22, s * 0.72, s * 0.72), 0, 180 * 16)
        p.drawLine(QPointF(s * 0.5, s * 0.62), QPointF(s * 0.68, s * 0.38))
        p.drawEllipse(QRectF(s * 0.44, s * 0.56, s * 0.12, s * 0.12))
    elif kind == "exploit":
        p.drawEllipse(QRectF(s * 0.18, s * 0.18, s * 0.64, s * 0.64))
        p.drawLine(QPointF(s * 0.50, s * 0.10), QPointF(s * 0.50, s * 0.30))
        p.drawLine(QPointF(s * 0.50, s * 0.70), QPointF(s * 0.50, s * 0.90))
        p.drawLine(QPointF(s * 0.10, s * 0.50), QPointF(s * 0.30, s * 0.50))
        p.drawLine(QPointF(s * 0.70, s * 0.50), QPointF(s * 0.90, s * 0.50))
    elif kind == "kev":
        path = QPainterPath()
        path.moveTo(s * 0.50, s * 0.14)
        path.lineTo(s * 0.86, s * 0.82)
        path.lineTo(s * 0.14, s * 0.82)
        path.closeSubpath()
        p.drawPath(path)
        p.drawLine(QPointF(s * 0.50, s * 0.38), QPointF(s * 0.50, s * 0.59))
        p.drawPoint(QPointF(s * 0.50, s * 0.70))
    elif kind == "history":
        p.drawEllipse(QRectF(s * 0.15, s * 0.15, s * 0.70, s * 0.70))
        p.drawLine(QPointF(s * 0.50, s * 0.28), QPointF(s * 0.50, s * 0.52))
        p.drawLine(QPointF(s * 0.50, s * 0.52), QPointF(s * 0.68, s * 0.62))
    elif kind == "reports":
        path = QPainterPath()
        path.moveTo(s * 0.22, s * 0.14)
        path.lineTo(s * 0.62, s * 0.14)
        path.lineTo(s * 0.78, s * 0.30)
        path.lineTo(s * 0.78, s * 0.86)
        path.lineTo(s * 0.22, s * 0.86)
        path.closeSubpath()
        p.drawPath(path)
        p.drawLine(QPointF(s * 0.34, s * 0.50), QPointF(s * 0.66, s * 0.50))
        p.drawLine(QPointF(s * 0.34, s * 0.66), QPointF(s * 0.58, s * 0.66))
    elif kind == "watchlist":
        path = QPainterPath()
        path.moveTo(s * 0.12, s * 0.50)
        path.quadTo(s * 0.50, s * 0.14, s * 0.88, s * 0.50)
        path.quadTo(s * 0.50, s * 0.86, s * 0.12, s * 0.50)
        p.drawPath(path)
        p.drawEllipse(QRectF(s * 0.39, s * 0.39, s * 0.22, s * 0.22))
    elif kind == "settings":
        p.drawEllipse(QRectF(s * 0.34, s * 0.34, s * 0.32, s * 0.32))
        for deg in range(0, 360, 45):
            rad = math.radians(deg)
            p.drawLine(
                QPointF(s * (0.5 + 0.26 * math.cos(rad)), s * (0.5 + 0.26 * math.sin(rad))),
                QPointF(s * (0.5 + 0.36 * math.cos(rad)), s * (0.5 + 0.36 * math.sin(rad))),
            )
    else:
        p.drawEllipse(QRectF(s * 0.2, s * 0.2, s * 0.6, s * 0.6))
    p.end()
    return QIcon(pm)


class LogoWidget(QWidget):
    """Minimal geometric shield + crosshair CVEHUNTER emblem."""

    def __init__(self, size: int = 30, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(size, size)

    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = float(self.width()), float(self.height())
        path = QPainterPath()
        path.moveTo(w * 0.5, h * 0.06)
        path.lineTo(w * 0.90, h * 0.22)
        path.lineTo(w * 0.84, h * 0.62)
        path.quadTo(w * 0.74, h * 0.84, w * 0.5, h * 0.94)
        path.quadTo(w * 0.26, h * 0.84, w * 0.16, h * 0.62)
        path.lineTo(w * 0.10, h * 0.22)
        path.closeSubpath()
        p.setBrush(QColor("#9F1239"))
        p.setPen(QPen(QColor("#FB7185"), 1.3))
        p.drawPath(path)

        p.setPen(QPen(QColor("#FFFFFF"), 1.6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawEllipse(QRectF(w * 0.33, h * 0.32, w * 0.34, h * 0.34))
        p.drawLine(QPointF(w * 0.5, h * 0.23), QPointF(w * 0.5, h * 0.36))
        p.drawLine(QPointF(w * 0.5, h * 0.62), QPointF(w * 0.5, h * 0.75))
        p.drawLine(QPointF(w * 0.24, h * 0.49), QPointF(w * 0.37, h * 0.49))
        p.drawLine(QPointF(w * 0.63, h * 0.49), QPointF(w * 0.76, h * 0.49))
        p.end()


class SeverityDonutChart(QWidget):
    """Real-data donut chart displaying CVE severity distribution."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._counts: dict[str, int] = {}
        self.setMinimumHeight(190)

    def set_data(self, counts: dict[str, int]) -> None:
        self._counts = dict(counts or {})
        self.update()

    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = float(self.width()), float(self.height())
        segments = [
            ("CRITICAL", int(self._counts.get("CRITICAL", 0)), QColor("#EF4444")),
            ("HIGH", int(self._counts.get("HIGH", 0)), QColor("#F97316")),
            ("MEDIUM", int(self._counts.get("MEDIUM", 0)), QColor("#EAB308")),
            ("LOW", int(self._counts.get("LOW", 0)), QColor("#22C55E")),
            ("OTHER", int(self._counts.get("NONE", 0)) + int(self._counts.get("UNKNOWN", 0)), QColor("#64748B")),
        ]
        total = sum(v for _, v, _ in segments)
        diameter = min(w * 0.46, h * 0.78)
        cx = max(diameter / 2 + 16, w * 0.28)
        cy = h * 0.5
        rect = QRectF(cx - diameter / 2, cy - diameter / 2, diameter, diameter)
        thickness = max(14.0, diameter * 0.20)

        if total == 0:
            p.setPen(QPen(QColor("#243044"), thickness))
            p.drawEllipse(rect)
            p.setPen(QColor("#94A3B8"))
            f = QFont(self.font())
            f.setPointSize(11)
            f.setBold(True)
            p.setFont(f)
            p.drawText(rect, Qt.AlignmentFlag.AlignCenter, "No Data")
        else:
            start_angle = 90.0 * 16
            for _, val, color in segments:
                if val <= 0:
                    continue
                span = -(val / total) * 360.0 * 16
                p.setPen(QPen(color, thickness, Qt.PenStyle.SolidLine, Qt.PenCapStyle.FlatCap))
                p.drawArc(rect, int(start_angle), int(span))
                start_angle += span

            p.setPen(QColor("#E5E9F0"))
            f = QFont(self.font())
            f.setPointSize(18)
            f.setBold(True)
            p.setFont(f)
            p.drawText(QRectF(rect.x(), rect.y() - 8, rect.width(), rect.height()), Qt.AlignmentFlag.AlignCenter, str(total))
            f2 = QFont(self.font())
            f2.setPointSize(8)
            p.setFont(f2)
            p.setPen(QColor("#94A3B8"))
            p.drawText(QRectF(rect.x(), rect.y() + 18, rect.width(), rect.height()), Qt.AlignmentFlag.AlignCenter, "INDEXED")

        # Legend
        lx = cx + diameter / 2 + 30
        ly = max(24.0, cy - len(segments) * 14.0)
        lf = QFont(self.font())
        lf.setPointSize(9)
        for label, val, color in segments:
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(color)
            p.drawRoundedRect(QRectF(lx, ly + 2, 10, 10), 2, 2)
            p.setFont(lf)
            p.setPen(QColor("#CBD5E1"))
            p.drawText(QRectF(lx + 16, ly - 2, 82, 18), Qt.AlignmentFlag.AlignVCenter, label)
            p.setPen(QColor("#E5E9F0"))
            pct = f" ({val * 100 // total}%)" if total else ""
            p.drawText(QRectF(lx + 90, ly - 2, 80, 18), Qt.AlignmentFlag.AlignVCenter, f"{val}{pct}")
            ly += 27.0
        p.end()


class HorizontalBarChart(QWidget):
    """Horizontal bar chart for most frequently affected products."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._items: list[dict] = []
        self.setMinimumHeight(190)

    def set_data(self, items: list[dict]) -> None:
        self._items = list(items or [])[:8]
        self.update()

    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = float(self.width()), float(self.height())
        if not self._items:
            p.setPen(QColor("#64748B"))
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "No affected product data indexed yet.")
            p.end()
            return

        max_val = max(int(i.get("count", 0)) for i in self._items) or 1
        row_h = min(28.0, (h - 16.0) / max(len(self._items), 1))
        label_w = min(165.0, w * 0.42)
        bar_max_w = max(40.0, w - label_w - 58.0)
        y = 10.0

        f = QFont(self.font())
        f.setPointSize(9)
        p.setFont(f)

        for item in self._items:
            label = str(item.get("label") or "")
            if len(label) > 22:
                label = label[:20] + "…"
            cnt = int(item.get("count", 0))
            p.setPen(QColor("#CBD5E1"))
            p.drawText(QRectF(6, y, label_w - 10, row_h), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, label)

            track_rect = QRectF(label_w, y + row_h * 0.25, bar_max_w, row_h * 0.48)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor("#1B2433"))
            p.drawRoundedRect(track_rect, 3, 3)

            fill_w = max(4.0, (cnt / max_val) * bar_max_w)
            fill_rect = QRectF(label_w, y + row_h * 0.25, fill_w, row_h * 0.48)
            p.setBrush(QColor("#BE123C"))
            p.drawRoundedRect(fill_rect, 3, 3)

            p.setPen(QColor("#E5E9F0"))
            p.drawText(QRectF(label_w + bar_max_w + 8, y, 42, row_h), Qt.AlignmentFlag.AlignVCenter, str(cnt))
            y += row_h
        p.end()


class TimelineBarChart(QWidget):
    """14-day activity bar chart for indexed CVEs and assessments."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._timeline: list[dict] = []
        self.setMinimumHeight(155)

    def set_data(self, timeline: list[dict]) -> None:
        self._timeline = list(timeline or [])
        self.update()

    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = float(self.width()), float(self.height())
        if not self._timeline:
            p.setPen(QColor("#64748B"))
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "No timeline activity yet.")
            p.end()
            return

        pad_l, pad_r, pad_t, pad_b = 14.0, 14.0, 22.0, 24.0
        plot_w = max(40.0, w - pad_l - pad_r)
        plot_h = max(30.0, h - pad_t - pad_b)
        max_val = max(
            [int(d.get("cves", 0)) + int(d.get("assessments", 0)) for d in self._timeline] + [1]
        )
        n = len(self._timeline)
        slot_w = plot_w / max(n, 1)

        # Baseline
        p.setPen(QPen(QColor("#243044"), 1))
        p.drawLine(QPointF(pad_l, pad_t + plot_h), QPointF(pad_l + plot_w, pad_t + plot_h))

        # Mini legend top-right
        lf = QFont(self.font())
        lf.setPointSize(8)
        p.setFont(lf)
        p.setBrush(QColor("#475569"))
        p.setPen(Qt.PenStyle.NoPen)
        p.drawRoundedRect(QRectF(w - 190, 4, 8, 8), 2, 2)
        p.setPen(QColor("#94A3B8"))
        p.drawText(QRectF(w - 178, 1, 80, 14), Qt.AlignmentFlag.AlignVCenter, "CVEs Indexed")
        p.setBrush(QColor("#BE123C"))
        p.setPen(Qt.PenStyle.NoPen)
        p.drawRoundedRect(QRectF(w - 92, 4, 8, 8), 2, 2)
        p.setPen(QColor("#94A3B8"))
        p.drawText(QRectF(w - 80, 1, 76, 14), Qt.AlignmentFlag.AlignVCenter, "Assessments")

        for idx, d in enumerate(self._timeline):
            cves = int(d.get("cves", 0))
            assess = int(d.get("assessments", 0))
            bx = pad_l + idx * slot_w + slot_w * 0.18
            bw = max(4.0, slot_w * 0.64)
            ch = (cves / max_val) * plot_h
            ah = (assess / max_val) * plot_h
            y_base = pad_t + plot_h

            if cves > 0:
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(QColor("#475569"))
                p.drawRoundedRect(QRectF(bx, y_base - ch, bw, ch), 2, 2)
            if assess > 0:
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(QColor("#BE123C"))
                p.drawRoundedRect(QRectF(bx, y_base - ch - ah, bw, ah), 2, 2)

            if idx % 2 == 0 or idx == n - 1:
                p.setPen(QColor("#64748B"))
                p.drawText(
                    QRectF(pad_l + idx * slot_w - 6, y_base + 4, slot_w + 12, 16),
                    Qt.AlignmentFlag.AlignCenter,
                    str(d.get("label") or ""),
                )
        p.end()


class CvssGaugeWidget(QWidget):
    """Semicircular CVSS 0.0–10.0 severity gauge."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._score = 0.0
        self._severity = "NONE"
        self._version = "3.1"
        self.setMinimumSize(220, 165)

    def set_score(self, score: float, severity: str, version: str = "3.1") -> None:
        self._score = max(0.0, min(10.0, float(score)))
        self._severity = (severity or "NONE").upper()
        self._version = version
        self.update()

    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = float(self.width()), float(self.height())
        size = min(w - 40.0, (h - 38.0) * 2.0)
        rect = QRectF((w - size) / 2.0, h - size / 2.0 - 30.0, size, size)
        pen_w = max(14.0, size * 0.11)

        # Background track
        p.setPen(QPen(QColor("#1E293B"), pen_w, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawArc(rect, 0, 180 * 16)

        color_map = {
            "CRITICAL": "#EF4444",
            "HIGH": "#F97316",
            "MEDIUM": "#EAB308",
            "LOW": "#22C55E",
            "NONE": "#64748B",
        }
        col = QColor(color_map.get(self._severity, "#64748B"))
        if self._score > 0:
            span = -int((self._score / 10.0) * 180.0 * 16)
            p.setPen(QPen(col, pen_w, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
            p.drawArc(rect, 180 * 16, span)

        # Numeric score
        f_num = QFont(self.font())
        f_num.setPointSize(24)
        f_num.setBold(True)
        p.setFont(f_num)
        p.setPen(col)
        p.drawText(QRectF(0, h - size * 0.44 - 16, w, 38), Qt.AlignmentFlag.AlignCenter, f"{self._score:.1f}")

        # Severity label (below semicircle baseline — never overlaps arc)
        f_sev = QFont(self.font())
        f_sev.setPointSize(9)
        f_sev.setBold(True)
        p.setFont(f_sev)
        p.setPen(QColor("#E5E9F0"))
        p.drawText(QRectF(0, h - 14, w, 14), Qt.AlignmentFlag.AlignCenter, f"{self._severity}  •  CVSS {self._version}")
        p.end()
