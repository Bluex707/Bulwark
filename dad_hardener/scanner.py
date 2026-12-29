
from __future__ import annotations

import re
from typing import List, NamedTuple, Optional, Tuple

ENTRY_NAMES = {"main", "wmain", "_tmain", "WinMain", "wWinMain", "_tWinMain"}


IDENT_RE = re.compile(r"[A-Za-z_]\w*")

KNR_RE = re.compile(r"(?:\s*[A-Za-z_][\w\s*,\[\]]*;)+\s*\{")

CONDITIONAL_RE = re.compile(r"\s*#\s*(ifdef|ifndef|if|elif|else|endif)\b")

LINE_RE = re.compile(r"[^\n]*\n|[^\n]+")

MARKER_RE = re.compile(r"PROTECT(_END)?(?![A-Za-z0-9_])(.*)", re.DOTALL)

class Comment(NamedTuple):
    start: int
    end: int
    text: str


class Marker(NamedTuple):
    start: int
    end: int
    closing: bool
    attrs: str



def scan(src: str) -> Tuple[str, List[Comment]]:
    out = list(src)
    comments: List[Comment] = []
    i, n = 0, len(src)

    def blank(a: int, b: int) -> None:
        for k in range(a, b):
            if out[k] not in "\r\n":
                out[k] = " "

    while i < n:
        two = src[i:i + 2]
        if two == "//":
            j = i + 2
            while j < n and src[j] != "\n":
                if src[j] == "\\" and src[j + 1:j + 2] == "\n":
                    j += 2
                elif src[j] == "\\" and src[j + 1:j + 3] == "\r\n":
                    j += 3
                else:
                    j += 1
            comments.append(Comment(i, j, src[i + 2:j]))
            blank(i, j)
            i = j
        elif two == "/*":
            j = src.find("*/", i + 2)
            stop = n if j < 0 else j
            end = n if j < 0 else j + 2
            comments.append(Comment(i, end, src[i + 2:stop]))
            blank(i, end)
            i = end
        elif src[i] in "\"'":
            quote, j = src[i], i + 1
            while j < n and src[j] != quote and src[j] != "\n":
                if src[j] == "\\":
                    j += 2 if src[j + 1:j + 3] == "\r\n" else 1
                j += 1
            blank(i + 1, min(j, n))
            i = j + 1
        else:
            i += 1
    return "".join(out), comments


class Structure(NamedTuple):
    code: str
    first_code: Optional[int]
    depth_at: List[int]


def analyse(src: str) -> Structure:
    masked, _ = scan(src)
    code = list(masked)
    depth_at = [0] * (len(src) + 1)
    depth = 0
    group_start: Optional[int] = None
    stack: List[int] = []
    first_code: Optional[int] = None
    pos, continued = 0, False

    for line in LINE_RE.findall(masked):
        directive = continued or line.lstrip().startswith("#")
        if directive:
            m = None if continued else CONDITIONAL_RE.match(line)
            if m:
                word = m.group(1)
                if word in ("if", "ifdef", "ifndef"):
                    if not stack:
                        group_start = pos
                    stack.append(depth)
                elif word in ("elif", "else"):
                    if stack:
                        depth = stack[-1]
                elif stack:
                    stack.pop()
                    if not stack:
                        group_start = None
            for k in range(pos, pos + len(line)):
                depth_at[k] = depth
                if code[k] not in "\r\n":
                    code[k] = " "
            continued = line.rstrip("\r\n").endswith("\\")
        else:
            if first_code is None and line.strip():
                first_code = group_start if group_start is not None else pos
            for k, ch in enumerate(line, pos):
                depth_at[k] = depth
                if ch in "({[":
                    depth += 1
                elif ch in ")}]":
                    depth = max(0, depth - 1)
        pos += len(line)
    depth_at[len(src)] = depth
    return Structure("".join(code), first_code, depth_at)


def insertion_point(src: str) -> int:
    first = analyse(src).first_code
    return len(src) if first is None else first


def entry_bodies(src: str) -> List[int]:
    info = analyse(src)
    code, found = info.code, []
    for m in IDENT_RE.finditer(code):
        if m.group() not in ENTRY_NAMES or info.depth_at[m.start()] != 0:
            continue
        i = m.end()
        while i < len(code) and code[i].isspace():
            i += 1
        if code[i:i + 1] != "(":
            continue
        level = 0
        while i < len(code):
            level += (code[i] == "(") - (code[i] == ")")
            i += 1
            if level == 0:
                break
        rest = code[i:]
        stripped = rest.lstrip()
        if stripped.startswith("{"):
            found.append(i + len(rest) - len(stripped) + 1)
        else:
            knr = KNR_RE.match(rest)
            if knr:
                found.append(i + knr.end())
    return found


def markers(src: str) -> List[Marker]:
    result = []
    for c in scan(src)[1]:
        text = c.text.strip()
        m = MARKER_RE.match(text)
        if m:
            result.append(Marker(c.start, c.end, bool(m.group(1)), m.group(2).strip()))

    return result


def balanced(src: str, start: int, end: int) -> bool:
    pairs, stack = {")": "(", "}": "{", "]": "["}, []
    for ch in analyse(src).code[start:end]:
        if ch in "({[":
            stack.append(ch)
        elif ch in pairs and (not stack or stack.pop() != pairs[ch]):
            return False
    return not stack


def line_of(src: str, offset: int) -> int:
    return src.count("\n", 0, offset) + 1
