"""Internal UI-hierarchy tree utilities for the device handler.

The one-shot `uiautomator dump` XML and the resident service's XML are both
parsed into (a) the flat element list `adb_ui_dump` has always returned and
(b) a retained parent/child tree. The flat list stays the tool-facing shape;
the tree backs hit-testing, selector matching and fingerprints (WP6/WP7/WP11)
and is never serialized into a tool result.

Nothing here talks to adb; the module is hermetic by construction.
"""

from __future__ import annotations

import unicodedata
from typing import Optional

# View classes that respond to a touch even without clickable="true"
# (ARC's interactive-class list, reimplemented; MIT-licensed original).
INTERACTIVE_CLASSES = frozenset({
    "android.widget.EditText",
    "android.widget.Button",
    "android.widget.ImageButton",
    "android.widget.CheckBox",
    "android.widget.Switch",
    "android.widget.RadioButton",
    "android.widget.Spinner",
    "android.widget.SeekBar",
})

# The standard uiautomator attribute set, plus the attributes the resident
# service may add (editable, hint) and tolerate (Naf, stale). The flat
# element list keeps string values.
_ATTR_NAMES = (
    "class", "text", "content-desc", "resource-id", "package", "bounds",
    "checkable", "checked", "clickable", "enabled", "focusable", "focused",
    "scrollable", "long-clickable", "password", "selected",
    "editable", "hint", "Naf", "stale",
)

# Report legend tokens (adb_ui_dump `note:flags:` line): token -> attribute.
FLAG_TOKENS = (
    ("clk", "clickable"),
    ("lclk", "long_clickable"),
    ("chk", "checkable"),
    ("chked", "checked"),
    ("scr", "scrollable"),
    ("focable", "focusable"),
    ("foc", "focused"),
    ("sel", "selected"),
    ("pwd", "password"),
    ("dis", "disabled"),
)

BOUNDS_KEYS = ("l", "t", "r", "b")


class UiNode:
    """One `<node>` of a uiautomator hierarchy, retained for tree walks.

    Booleans come from the XML's "true"/"false" attribute values; a missing
    attribute parses as False, matching how uiautomator omits default-off
    flags on older builds. `enabled` defaults to True (a node without the
    attribute is not disabled).
    """

    __slots__ = (
        "index", "parent", "children", "cls", "text", "desc", "resource_id",
        "package", "bounds", "bounds_str", "checkable", "checked", "clickable",
        "enabled", "focusable", "focused", "scrollable", "long_clickable",
        "password", "selected", "editable", "hint", "naf", "stale", "window",
    )

    def __init__(self) -> None:
        self.index = 0
        self.parent: Optional["UiNode"] = None
        self.children: list["UiNode"] = []
        self.cls = ""
        self.text = ""
        self.desc = ""
        self.resource_id = ""
        self.package = ""
        self.bounds: tuple[int, int, int, int] = (0, 0, 0, 0)
        self.bounds_str = ""
        self.checkable = False
        self.checked = False
        self.clickable = False
        self.enabled = True
        self.focusable = False
        self.focused = False
        self.scrollable = False
        self.long_clickable = False
        self.password = False
        self.selected = False
        self.editable = False
        self.hint = ""
        self.naf = False
        self.stale = False
        self.window: Optional[dict] = None

    # -- derived views ------------------------------------------------------

    @property
    def short_class(self) -> str:
        return (self.cls or "").split(".")[-1] or "Node"

    @property
    def area(self) -> int:
        l, t, r, b = self.bounds
        return max(0, r - l) * max(0, b - t)

    def contains(self, x: int, y: int) -> bool:
        """Half-open bounds test (l<=x<r and t<=y<b)."""
        l, t, r, b = self.bounds
        return l <= x < r and t <= y < b

    def center(self) -> tuple[int, int]:
        l, t, r, b = self.bounds
        return (l + r) // 2, (t + b) // 2

    def intersects(self, rect: tuple[int, int, int, int]) -> bool:
        l, t, r, b = self.bounds
        ol, ot, orr, ob = rect
        return l < orr and r > ol and t < ob and b > ot

    def child_count(self) -> int:
        return len(self.children)

    def element(self) -> dict:
        """The flat element dict (ui_tap_selector dry_run matches, the dump report).

        String values, and every flag is emitted only when it is the
        non-default value: `enabled: "false"` appears only on a disabled
        node, `checkable: "true"` only on a checkable one, and so on.
        This keeps heavy screens honest without inflating every row.
        """
        element = {
            "class": self.short_class,
            "bounds": self.bounds_str,
        }
        if self.text:
            element["text"] = self.text
        if self.desc:
            element["desc"] = self.desc
        if self.resource_id:
            element["id"] = self.resource_id
        if self.clickable:
            element["clickable"] = "true"
        if self.long_clickable:
            element["long_clickable"] = "true"
        if self.scrollable:
            element["scrollable"] = "true"
        if self.checkable:
            element["checkable"] = "true"
        if self.checked:
            element["checked"] = "true"
        if self.focusable:
            element["focusable"] = "true"
        if self.focused:
            element["focused"] = "true"
        if self.selected:
            element["selected"] = "true"
        if self.password:
            element["password"] = "true"
        if self.editable:
            element["editable"] = "true"
        if not self.enabled:
            element["enabled"] = "false"
        if self.hint:
            element["hint"] = self.hint
        if self.stale:
            element["stale"] = "true"
        return element


def parse_bounds_str(value: Optional[str]) -> Optional[tuple[int, int, int, int]]:
    """`[l,t][r,b]` -> (l, t, r, b), or None when it does not parse."""
    import re

    if not isinstance(value, str):
        return None
    match = re.fullmatch(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]", value.strip())
    if not match:
        return None
    l, t, r, b = (int(part) for part in match.groups())
    return (l, t, r, b)


def interesting(node: UiNode) -> bool:
    """The adb_ui_dump listing rule (WP1): labelled, stateful or interactive."""
    return bool(
        node.text
        or node.desc
        or node.resource_id
        or node.hint
        or node.clickable
        or node.long_clickable
        or node.checkable
        or node.checked
        or node.scrollable
        or node.focusable
        or node.focused
        or node.selected
        or node.password
        or node.editable
        or node.cls in INTERACTIVE_CLASSES
    )


def build_nodes(node_el, parent: Optional[UiNode], window: Optional[dict],
                out: list[UiNode]) -> UiNode:
    """Convert one XML `<node>` element (and its subtree) into UiNodes.

    `out` receives every node in document order; the flat element list is
    filtered from it afterwards. Unknown attributes are ignored; known
    attributes tolerate absence.
    """
    node = UiNode()
    node.parent = parent
    node.window = window
    attrs = node_el.attrib
    node.index = _to_int(attrs.get("index"), 0)
    node.cls = attrs.get("class", "") or ""
    node.text = attrs.get("text", "") or ""
    node.desc = attrs.get("content-desc", "") or ""
    node.resource_id = attrs.get("resource-id", "") or ""
    node.package = attrs.get("package", "") or ""
    node.hint = attrs.get("hint", "") or ""
    node.naf = attrs.get("Naf", "") == "true"
    node.stale = attrs.get("stale", "") == "true"
    parsed = parse_bounds_str(attrs.get("bounds"))
    if parsed is not None:
        node.bounds = parsed
        node.bounds_str = attrs["bounds"]
    for attr, target in (
        ("checkable", "checkable"), ("checked", "checked"),
        ("clickable", "clickable"), ("focusable", "focusable"),
        ("focused", "focused"), ("scrollable", "scrollable"),
        ("long-clickable", "long_clickable"), ("password", "password"),
        ("selected", "selected"), ("editable", "editable"),
    ):
        setattr(node, target, attrs.get(attr, "") == "true")
    enabled = attrs.get("enabled")
    if enabled == "false":
        node.enabled = False
    elif enabled is None and attrs.get("Naf") is None and parent is not None:
        # uiautomator always emits enabled; a one-shot dump without it means
        # the attribute was lost — treat as enabled, never silently disabled.
        node.enabled = True
    if parent is not None:
        parent.children.append(node)
    out.append(node)
    for child in node_el:
        if child.tag == "node":
            build_nodes(child, node, window, out)
    return node


def _to_int(value, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def short_resource_id(resource_id: str) -> str:
    """`com.example:id/title` -> `title`; a short id passes through."""
    if not resource_id:
        return ""
    return resource_id.rsplit("/", 1)[-1]


# ── WP7: stable content fingerprints ──────────────────────────────────────

_MASK32 = 0xFFFFFFFF


def java_string_hash(value: str) -> int:
    """Java `String.hashCode`: a 31-chain over UTF-16 code units.

    Python's builtin hash() is process-salted, so any fingerprint compared
    across calls or stored between them must use this unsalted form. Chars
    outside the BMP are two UTF-16 units (surrogate pair), encoded via
    utf-16-be so the chain matches Java's.
    """
    if not value:
        return 0
    data = value.encode("utf-16-be", "surrogatepass")
    h = 0
    for i in range(0, len(data), 2):
        unit = (data[i] << 8) | data[i + 1]
        h = (31 * h + unit) & _MASK32
    if h >= 0x80000000:
        h -= 0x100000000
    return h


def node_fingerprint_hash(node: UiNode) -> int:
    """One node's contribution hash (ARC's scheme, reimplemented).

    hash = 17; hash = 31*hash + hash(class or 0); hash = 31*hash +
    hash(text or 0); then + l + t + r + b and child_count, each folded
    through the 31-chain.
    """
    l, t, r, b = node.bounds
    h = 17
    h = (31 * h + java_string_hash(node.cls)) & _MASK32
    h = (31 * h + java_string_hash(node.text)) & _MASK32
    h = (31 * h + l) & _MASK32
    h = (31 * h + t) & _MASK32
    h = (31 * h + r) & _MASK32
    h = (31 * h + b) & _MASK32
    h = (31 * h + len(node.children)) & _MASK32
    if h >= 0x80000000:
        h -= 0x100000000
    return h


def histogram(nodes: list[UiNode]) -> list[int]:
    """A 256-bin histogram over the nodes' fingerprint hashes."""
    bins = [0] * 256
    for node in nodes:
        h = node_fingerprint_hash(node)
        bucket = (h & 0x7FFFFFFF) % 256
        bins[bucket] += 1
    return bins


def tree_fingerprint(roots: list[UiNode]) -> str:
    """An ordered, unsalted fingerprint of a whole tree, as 8 hex digits.

    The node hashes folded through the same 31-chain in tree order, so the
    value is stable across processes (paged-dump cursors compare it).
    """
    h = 17
    for root in roots:
        for node in iter_nodes(root):
            h = (31 * h + node_fingerprint_hash(node)) & _MASK32
    return f"{h:08x}"


def histogram_similarity(a: list[int], b: list[int]) -> int:
    """0-100 similarity of two histograms (ARC's formula, reimplemented).

    100 - (Σ|a[i]-b[i]| * 100) / (2 * max(Σa, Σb)); two empty histograms
    are identical (100). Integer arithmetic, clamped.
    """
    total_a = sum(a)
    total_b = sum(b)
    denom = 2 * max(total_a, total_b)
    if denom == 0:
        return 100
    delta = sum(abs(x - y) for x, y in zip(a, b, strict=False))
    score = 100 - (delta * 100) / denom
    if score < 0:
        return 0
    if score > 100:
        return 100
    return int(score)


# ── selector matching (WP6/WP11) ──────────────────────────────────────────

def id_matches(node: UiNode, resource_id: str) -> bool:
    """Full id or the short id after the last `/`.

    A query carrying a `/` (a full id) only matches exactly; a bare short
    id (`title`) matches any package's `…/title`.
    """
    if node.resource_id == resource_id:
        return True
    return bool(resource_id) and "/" not in resource_id \
        and node.resource_id.rsplit("/", 1)[-1] == resource_id


def _contains_ci(haystack: str, needle: str) -> bool:
    return needle.lower() in haystack.lower()


def node_matches(
    node: UiNode, *,
    text: Optional[str] = None,
    desc: Optional[str] = None,
    resource_id: Optional[str] = None,
    class_name: Optional[str] = None,
    exact: bool = True,
) -> bool:
    """Selector matching shared by ui_tap_selector / ui_scroll_to.

    `text` keeps the legacy meaning of ui_tap_text/ui_wait_for: it matches
    the node's text OR its content-desc. Every given criterion ANDs; any
    criterion that is None is ignored. `exact=False` switches text/desc/id/
    class to case-insensitive substring matching.
    """
    if text is not None:
        if exact:
            if not (node.text == text or node.desc == text):
                return False
        elif not (_contains_ci(node.text, text) or _contains_ci(node.desc, text)):
            return False
    if desc is not None:
        if exact:
            if node.desc != desc:
                return False
        elif not _contains_ci(node.desc, desc):
            return False
    if resource_id is not None:
        if exact:
            if not id_matches(node, resource_id):
                return False
        elif not (_contains_ci(node.resource_id, resource_id)
                  or _contains_ci(short_resource_id(node.resource_id), resource_id)):
            return False
    if class_name is not None:
        if exact:
            # Accept the full view class or the short form (Button).
            want_short = class_name.rsplit(".", 1)[-1]
            if node.cls != class_name and node.short_class != want_short:
                return False
        elif not (_contains_ci(node.cls, class_name)
                  or _contains_ci(node.short_class, class_name)):
            return False
    # At least one criterion must actually be set, so an empty selector
    # never matches everything by accident.
    return not (
        text is None and desc is None
        and resource_id is None and class_name is None
    )


def iter_nodes(root: UiNode) -> list[UiNode]:
    """The root and all descendants, document order."""
    out = [root]
    for child in root.children:
        out.extend(iter_nodes(child))
    return out


def find_nodes(
    roots: list[UiNode], *,
    text: Optional[str] = None,
    desc: Optional[str] = None,
    resource_id: Optional[str] = None,
    class_name: Optional[str] = None,
    exact: bool = True,
) -> list[UiNode]:
    """All nodes matching the criteria, across every retained window root."""
    matches: list[UiNode] = []
    for root in roots:
        for node in iter_nodes(root):
            if node_matches(
                node, text=text, desc=desc, resource_id=resource_id,
                class_name=class_name, exact=exact,
            ):
                matches.append(node)
    return matches


def element_name(node: UiNode) -> str:
    """A human label for a node (ui_tap_selector's `name` field).

    The node's own text or desc wins; otherwise the joined text/desc/hint of
    its descendants, first skipping nested actionable subtrees (a button's
    label should not become its child icon's name) and, when that finds
    nothing, including them.
    """
    if node.text:
        return node.text
    if node.desc:
        return node.desc

    def collect(n: UiNode, skip_actionable: bool) -> list[str]:
        parts: list[str] = []
        for child in n.children:
            if skip_actionable and takes_taps(child):
                continue
            label = child.text or child.desc or child.hint
            if label:
                parts.append(label)
            else:
                parts.extend(collect(child, skip_actionable))
        return parts

    parts = collect(node, True)
    if not parts:
        parts = collect(node, False)
    return " ".join(parts)


# ── hit-testing (WP6) ─────────────────────────────────────────────────────

def takes_taps(node: UiNode) -> bool:
    """Whether a touch dispatched at the node reaches a handler here.

    Clickable, long-clickable and checkable nodes handle taps; the
    interactive classes (EditText, Button, Spinner, …) do even without the
    flag. A disabled node never takes the tap (Android does not dispatch
    touch to disabled views), but its descendants still can.
    """
    if not node.enabled:
        return False
    return bool(
        node.clickable
        or node.long_clickable
        or node.checkable
        or node.cls in INTERACTIVE_CLASSES
    )


def tap_target(root: UiNode, x: int, y: int) -> Optional[UiNode]:
    """The node a tap at (x, y) is dispatched to (Android semantics).

    Children are offered in reverse document order (later siblings draw on
    top, exactly like Android's dispatchTouchEvent walk). The first child
    containing the point that reaches a tap handler wins; otherwise this
    node itself takes the tap when it handles one. A disabled node is
    skipped (its subtree is still offered). Bounds are half-open.
    """
    for child in reversed(root.children):
        if child.contains(x, y):
            found = tap_target(child, x, y)
            if found is not None:
                return found
    if root.contains(x, y) and takes_taps(root):
        return root
    return None


def is_descendant(candidate: UiNode, ancestor: UiNode) -> bool:
    node = candidate.parent
    while node is not None:
        if node is ancestor:
            return True
        node = node.parent
    return False


def is_tappable(root: UiNode, node: UiNode) -> bool:
    """Whether a tap at the node's centre reaches it or one of its children.

    A late overlay sibling covering the centre makes this False; a
    clickable child at the centre keeps it True (the tap still acts within
    the element's bounds).
    """
    x, y = node.center()
    target = tap_target(root, x, y)
    if target is None:
        return False
    return target is node or is_descendant(target, node)


# ── dead-key accent composition (WP3.2) ──────────────────────────────────

_DEAD_KEY_MARKS = {
    0x0300: "\u0300",   # combining grave (dead-key grave)
    0x0301: "\u0301",   # combining acute (dead-key acute)
    0x0302: "\u0302",   # combining circumflex
    0x0303: "\u0303",   # combining tilde
    0x0308: "\u0308",   # combining diaeresis
}


def compose_dead_key(char: str) -> Optional[str]:
    """Rewrite one character as `mark + base` for the dead-key input path.

    A char is compose-able when its NFD form is exactly one ASCII letter
    plus one of the five marks Android's virtual keyboard dead keys produce
    (combining grave, acute, circumflex, tilde, diaeresis). Returns the
    `mark + base` string — the COMBINING character first, the base letter
    second: Android 16's `input text` composes that pair (verified live)
    and crashes on the accent SIGN characters (U+00B4 etc. are not in the
    virtual keyboard's key character map). None when the char cannot be
    typed that way.
    """
    if ord(char) < 128:
        return None  # ASCII never needs composing
    decomposed = unicodedata.normalize("NFD", unicodedata.normalize("NFC", char))
    if len(decomposed) != 2:
        return None
    base, mark = decomposed[0], decomposed[1]
    if ord(base) > 127 or not base.isalpha():
        return None
    code = ord(mark)
    if code not in _DEAD_KEY_MARKS:
        return None
    # The rewrite must never create the `%s` two-char sequence that
    # `input text` turns into a space; a combining mark is never "%".
    return _DEAD_KEY_MARKS[code] + base
