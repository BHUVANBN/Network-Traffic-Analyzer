"""
Native desktop icons for the dashboard.

On Linux the GNOME *symbolic* icons of the user's icon theme (e.g. Yaru on
Ubuntu, Adwaita on Fedora) are loaded at runtime and inlined as SVG, recoloured
to `currentColor` so they follow the light/dark text colour exactly like they
do in GTK apps. Nothing is copied into this repository: on systems without
those themes (Windows/macOS) simple built-in line icons are used instead.

Override the theme with the SENTINEL_ICON_THEME environment variable.
"""
import functools
import os
import re
import subprocess
from pathlib import Path

ICON_DIRS = [Path.home() / ".local/share/icons", Path("/usr/local/share/icons"),
             Path("/usr/share/icons")]

# purpose -> GNOME symbolic icon names to try (first match wins)
ICONS = {
    "app":      ["security-high-symbolic", "channel-secure-symbolic"],
    "network":  ["network-wired-symbolic", "org.gnome.Settings-network-symbolic"],
    "traffic":  ["network-transmit-receive-symbolic"],
    "monitor":  ["org.gnome.Usage-symbolic", "utilities-system-monitor-symbolic"],
    "speed":    ["speedometer-symbolic", "power-profile-performance-symbolic"],
    "warning":  ["dialog-warning-symbolic"],
    "error":    ["dialog-error-symbolic", "dialog-warning-symbolic"],
    "ok":       ["emblem-ok-symbolic", "object-select-symbolic"],
    "info":     ["dialog-information-symbolic"],
    "globe":    ["globe-symbolic", "web-browser-symbolic"],
    "location": ["mark-location-symbolic", "find-location-symbolic"],
    "server":   ["network-server-symbolic", "computer-symbolic"],
    "computer": ["computer-symbolic"],
    "dns":      ["network-workgroup-symbolic", "network-server-symbolic"],
    "list":     ["view-list-symbolic"],
    "upload":   ["network-transmit-symbolic"],
    "download": ["network-receive-symbolic"],
    "history":  ["document-open-recent-symbolic", "preferences-system-time-symbolic"],
    "search":   ["system-search-symbolic"],
}

# Minimal 16x16 stroke fallbacks (own artwork) for non-GNOME systems.
_FALLBACK = {
    "app":      "M8 1.5 2.5 3.5v4c0 3.5 2.4 6 5.5 7 3.1-1 5.5-3.5 5.5-7v-4z",
    "network":  "M6 1.5h4v3H6zM1.5 11.5h4v3h-4zM10.5 11.5h4v3h-4zM8 4.5v3M3.5 11.5V9h9v2.5",
    "traffic":  "M5 14V2L2 5M11 2v12l3-3",
    "monitor":  "M1 8h3l2-5 4 10 2-5h3",
    "speed":    "M2.5 12a6 6 0 1 1 11 0M8 9l3-3",
    "warning":  "M8 1.5 1 14h14zM8 6v4M8 12v.01",
    "error":    "M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13zM5.5 5.5l5 5M10.5 5.5l-5 5",
    "ok":       "M3 8.5l3 3 7-7",
    "info":     "M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13zM8 7v4M8 5v.01",
    "globe":    "M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13zM1.5 8h13M8 1.5c2 2 2 11 0 13M8 1.5c-2 2-2 11 0 13",
    "location": "M8 14.5s5-4.5 5-8.5a5 5 0 0 0-10 0c0 4 5 8.5 5 8.5zM8 7.5a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3z",
    "server":   "M2 2h12v5H2zM2 9h12v5H2zM4.5 4.5h.01M4.5 11.5h.01",
    "computer": "M1.5 2.5h13v8h-13zM5 14h6M8 10.5V14",
    "dns":      "M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13zM1.5 8h13",
    "list":     "M2 3.5h12M2 8h12M2 12.5h12",
    "upload":   "M8 14V2M3.5 6.5 8 2l4.5 4.5",
    "download": "M8 2v12M3.5 9.5 8 14l4.5-4.5",
    "history":  "M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13zM8 4.5V8l2.5 1.5",
    "search":   "M7 1.5a5.5 5.5 0 1 0 0 11 5.5 5.5 0 0 0 0-11zM11 11l3.5 3.5",
}


def _current_theme():
    env = os.environ.get("SENTINEL_ICON_THEME")
    if env:
        return env
    try:
        out = subprocess.run(["gsettings", "get", "org.gnome.desktop.interface", "icon-theme"],
                             capture_output=True, text=True, timeout=2)
        name = out.stdout.strip().strip("'\"")
        if name:
            return name
    except Exception:
        pass
    return "Yaru" if Path("/usr/share/icons/Yaru").is_dir() else "Adwaita"


def _theme_dir(name):
    for base in ICON_DIRS:
        d = base / name
        if d.is_dir():
            return d
    return None


def _theme_chain(name):
    """The theme plus everything it inherits from (index.theme), then Adwaita."""
    chain, todo = [], [name]
    while todo:
        n = todo.pop(0)
        if n in chain or n == "hicolor":
            continue
        d = _theme_dir(n)
        if d is None:
            continue
        chain.append(n)
        try:
            text = (d / "index.theme").read_text(errors="ignore")
            m = re.search(r"^Inherits\s*=\s*(.+)$", text, re.M)
            if m:
                todo.extend(x.strip() for x in m.group(1).split(",") if x.strip())
        except OSError:
            pass
    if "Adwaita" not in chain and _theme_dir("Adwaita"):
        chain.append("Adwaita")
    return chain


@functools.lru_cache(maxsize=1)
def _index():
    """Maps icon name -> SVG path for every scalable/symbolic icon in the chain."""
    found = {}
    for theme in _theme_chain(_current_theme()):
        d = _theme_dir(theme)
        for sub in ("scalable", "symbolic"):
            root = d / sub
            if not root.is_dir():
                continue
            for dirpath, _, files in os.walk(root):
                for f in files:
                    if f.endswith("-symbolic.svg"):
                        found.setdefault(f[:-4], Path(dirpath) / f)
    return found


_COLOR_ATTR = re.compile(r'(fill|stroke)\s*=\s*"(?!none)[^"]*"')
_COLOR_CSS = re.compile(r'(fill|stroke)\s*:\s*(?!none)[^;"]+')


def _clean_svg(raw):
    if "<script" in raw.lower() or "<foreignobject" in raw.lower():
        return None
    raw = re.sub(r"<\?xml[^>]*\?>|<!--.*?-->|<!DOCTYPE[^>]*>", "", raw, flags=re.S)
    raw = re.sub(r"<metadata.*?</metadata>|<title>.*?</title>", "", raw, flags=re.S)
    raw = _COLOR_ATTR.sub(r'\1="currentColor"', raw)
    raw = _COLOR_CSS.sub(r"\1:currentColor", raw)
    m = re.search(r"<svg\b[^>]*>", raw)
    if not m:
        return None
    vb = re.search(r'viewBox\s*=\s*"([^"]+)"', m.group(0))
    viewbox = vb.group(1) if vb else "0 0 16 16"
    inner = raw[m.end():raw.rfind("</svg>")]
    return viewbox, inner.strip()


@functools.lru_cache(maxsize=None)
def _load(purpose):
    idx = _index()
    for name in ICONS.get(purpose, [purpose]):
        path = idx.get(name)
        if path:
            try:
                parsed = _clean_svg(path.read_text(errors="ignore"))
                if parsed:
                    return parsed + (True,)
            except OSError:
                pass
    d = _FALLBACK.get(purpose, "M8 3a5 5 0 1 0 0 10A5 5 0 0 0 8 3z")
    return "0 0 16 16", f'<path d="{d}"/>', False


def icon(purpose, size=16, cls="ico", style=""):
    """Inline SVG for `purpose` (see ICONS), coloured with currentColor."""
    viewbox, inner, native = _load(purpose)
    paint = ('fill="currentColor"' if native else
             'fill="none" stroke="currentColor" stroke-width="1.3" '
             'stroke-linecap="round" stroke-linejoin="round"')
    return (f'<svg class="{cls}" width="{size}" height="{size}" viewBox="{viewbox}" '
            f'{paint} aria-hidden="true" style="{style}">{inner}</svg>')


def using_system_icons():
    return bool(_index())
