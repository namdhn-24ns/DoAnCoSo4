"""Bộ giải mã (deobfuscator) tĩnh cho JavaScript trong PDF.

Nguyên tắc an toàn: **không bao giờ thực thi mã**. Chỉ biến đổi chuỗi bằng regex/giải mã, lặp
nhiều lớp cho tới khi ổn định:

* escape ``\\x41`` (hex), ``\\u0041`` (unicode), ``\\101`` (bát phân)
* ``unescape("%u9090%41")``, ``decodeURIComponent("%41")``
* ``String.fromCharCode(72, 0x69)``
* ``atob("...")`` (base64)
* nối chuỗi ``"ev" + "al"`` và đảo chuỗi ``"abc".split("").reverse().join("")``
* bóc ``eval("literal")``

Sau đó trích IoC (URL, IP), API khai thác đã biết (kèm CVE) và dấu hiệu heap spray.
"""
from __future__ import annotations

import base64
import re
import binascii
from typing import Dict, List
from urllib.parse import unquote

MAX_LAYERS = 12
MAX_OUTPUT = 200_000

_Q = r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\''
_ESC = re.compile(r"\\(u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[0-7]{1,3}|.)", re.S)
_SIMPLE = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v"}


# ---------------------------------------------------------------- tiện ích chuỗi JS
def js_unescape_body(body: str) -> str:
    """Giải mã escape trong thân chuỗi literal JS (không gồm dấu nháy)."""
    def rep(m: re.Match) -> str:
        e = m.group(1)
        if e[0] == "u" and len(e) == 5:
            return chr(int(e[1:], 16))
        if e[0] == "x" and len(e) == 3:
            return chr(int(e[1:], 16))
        if e[0] in "01234567":
            return chr(int(e, 8) & 0xFF)
        return _SIMPLE.get(e, e)
    return _ESC.sub(rep, body)


def to_js_literal(text: str) -> str:
    """Dựng lại literal "..."; ký tự không in được giữ dạng \\xNN / \\uNNNN để không lặp vô hạn."""
    out = ['"']
    for ch in text:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif 32 <= o < 127:
            out.append(ch)
        elif o < 256:
            out.append(f"\\x{o:02x}")
        else:
            out.append(f"\\u{o:04x}")
    out.append('"')
    return "".join(out)


def js_percent_unescape(s: str) -> str:
    """Mô phỏng ``unescape()`` của JavaScript (%uXXXX và %XX)."""
    return re.sub(r"%u([0-9a-fA-F]{4})|%([0-9a-fA-F]{2})",
                  lambda m: chr(int(m.group(1) or m.group(2), 16)), s)


def _literal_body(lit: str) -> str:
    return js_unescape_body(lit[1:-1])


def _nonprintable_ratio(s: str) -> float:
    if not s:
        return 0.0
    bad = sum(1 for c in s if not (32 <= ord(c) < 127 or c in "\r\n\t"))
    return bad / len(s)


# ---------------------------------------------------------------- các bước giải mã
class _State:
    def __init__(self) -> None:
        self.techniques: Dict[str, int] = {}
        self.shellcode_like = False

    def hit(self, name: str, n: int = 1) -> None:
        if n:
            self.techniques[name] = self.techniques.get(name, 0) + n


def _step_escapes(code: str, st: _State) -> str:
    def make(kind: str, base: int, label: str):
        def rep(m: re.Match) -> str:
            before = len(m.string[:m.start()]) - len(m.string[:m.start()].rstrip("\\"))
            if before % 2 == 1:  # backslash đứng trước đã là escape của chính nó
                return m.group(0)
            v = int(m.group(1), base)
            ch = chr(v)
            if 0x20 <= v < 0x7F and ch not in "\\\"'":
                st.hit(label)
                return ch
            return m.group(0)
        return rep
    code = re.sub(r"\\x([0-9a-fA-F]{2})", make("hex", 16, "Hex escape (\\x41)"), code)
    code = re.sub(r"\\u([0-9a-fA-F]{4})", make("uni", 16, "Unicode escape (\\u0041)"), code)
    code = re.sub(r"\\([0-3][0-7]{2})", make("oct", 8, "Octal escape (\\101)"), code)
    return code


def _step_concat(code: str, st: _State) -> str:
    pat = re.compile(r'("(?:\\.|[^"\\\n])*")\s*\+\s*("(?:\\.|[^"\\\n])*")|'
                     r"('(?:\\.|[^'\\\n])*')\s*\+\s*('(?:\\.|[^'\\\n])*')")
    for _ in range(500):
        new, n = pat.subn(lambda m: (m.group(1)[:-1] + m.group(2)[1:]) if m.group(1)
                          else (m.group(3)[:-1] + m.group(4)[1:]), code, count=50)
        if n == 0:
            break
        st.hit('Nối chuỗi ("a" + "b")', n)
        code = new
    return code


def _step_fromcharcode(code: str, st: _State) -> str:
    pat = re.compile(r"String\s*\.\s*fromCharCode\s*\(\s*((?:0x[0-9a-fA-F]+|\d+)"
                     r"(?:\s*,\s*(?:0x[0-9a-fA-F]+|\d+))*)\s*\)")

    def rep(m: re.Match) -> str:
        try:
            chars = "".join(chr(int(x.strip(), 0)) for x in m.group(1).split(","))
        except (ValueError, OverflowError):
            return m.group(0)
        st.hit("String.fromCharCode()")
        return to_js_literal(chars)
    return pat.sub(rep, code)


def _step_unescape(code: str, st: _State) -> str:
    def rep_unescape(m: re.Match) -> str:
        decoded = js_percent_unescape(_literal_body(m.group(1)))
        if len(decoded) >= 4 and _nonprintable_ratio(decoded) > 0.3:
            st.shellcode_like = True
            st.hit("unescape() → dữ liệu nhị phân/shellcode")
        else:
            st.hit("unescape()")
        return to_js_literal(decoded)

    def rep_uri(m: re.Match) -> str:
        st.hit("decodeURIComponent()")
        return to_js_literal(unquote(_literal_body(m.group(1))))
    code = re.sub(r"\bunescape\s*\(\s*(" + _Q + r")\s*\)", rep_unescape, code)
    code = re.sub(r"\bdecodeURI(?:Component)?\s*\(\s*(" + _Q + r")\s*\)", rep_uri, code)
    return code


def _step_atob(code: str, st: _State) -> str:
    def rep(m: re.Match) -> str:
        try:
            raw = base64.b64decode(_literal_body(m.group(1)) + "==", validate=False)
        except (binascii.Error, ValueError):
            return m.group(0)
        text = raw.decode("utf-8", errors="replace")
        if _nonprintable_ratio(text) > 0.15:
            return m.group(0)
        st.hit("atob() (base64)")
        return to_js_literal(text)
    return re.sub(r"\batob\s*\(\s*(" + _Q + r")\s*\)", rep, code)


def _step_reverse(code: str, st: _State) -> str:
    pat = re.compile(r"(" + _Q + r")\s*\.\s*split\s*\(\s*(?:\"\"|'')\s*\)\s*\.\s*reverse\s*\(\s*\)"
                     r"\s*\.\s*join\s*\(\s*(?:\"\"|'')\s*\)")

    def rep(m: re.Match) -> str:
        st.hit("Đảo chuỗi (split/reverse/join)")
        return to_js_literal(_literal_body(m.group(1))[::-1])
    return pat.sub(rep, code)


def _step_eval(code: str, st: _State) -> str:
    def rep(m: re.Match) -> str:
        inner = _literal_body(m.group(1))
        if len(inner) > MAX_OUTPUT:
            return m.group(0)
        st.hit("Bóc eval(chuỗi literal)")
        return f"/* eval → */ {inner}"
    return re.sub(r"\beval\s*\(\s*(" + _Q + r")\s*\)\s*;?", rep, code)


_STEPS = (_step_escapes, _step_concat, _step_fromcharcode, _step_unescape,
          _step_atob, _step_reverse, _step_eval)


def deobfuscate(code: str) -> dict:
    """Giải mã nhiều lớp. Trả về dict gồm mã đã giải mã và danh sách kỹ thuật đã gặp."""
    original = code or ""
    st = _State()
    current = original
    layers = 0
    for _ in range(MAX_LAYERS):
        before = current
        for step in _STEPS:
            current = step(current, st)
            if len(current) > MAX_OUTPUT:
                current = current[:MAX_OUTPUT]
                break
        if current == before:
            break
        layers += 1
    return {
        "deobfuscated": current,
        "changed": current != original,
        "layers": layers,
        "techniques": st.techniques,
        "shellcode_like": st.shellcode_like,
    }


# ---------------------------------------------------------------- IoC & API khai thác
URL_RE = re.compile(r"(?i)\b(?:https?|ftp|file)://[^\s\"'<>\)\]\\]+")
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")

# (regex, CVE hoặc None, mức độ, mô tả)
DANGEROUS_APIS = [
    (r"\butil\.printf\s*\(", "CVE-2008-2992", "high", "util.printf: tràn bộ đệm định dạng chuỗi"),
    (r"\bCollab\.collectEmailInfo\s*\(", "CVE-2007-5659", "high", "Collab.collectEmailInfo: tràn bộ đệm"),
    (r"\bCollab\.getIcon\s*\(", "CVE-2009-0927", "high", "Collab.getIcon: tràn bộ đệm stack"),
    (r"\bmedia\.newPlayer\s*\(", "CVE-2009-4324", "high", "media.newPlayer: use-after-free"),
    (r"\.getAnnots\s*\(", "CVE-2009-1492", "high", "getAnnots: lỗi xử lý tham số"),
    (r"\bspell\.customDictionaryOpen\s*\(", "CVE-2009-1493", "high", "spell.customDictionaryOpen: lỗi bộ nhớ"),
    (r"\bexportDataObject\s*\(", None, "high", "exportDataObject: ghi file nhúng ra đĩa/thực thi"),
    (r"\bActiveXObject\b|\bWScript\.Shell\b|\bShell\.Application\b", None, "high", "Gọi đối tượng ActiveX/Shell"),
    (r"\bapp\.launchURL\s*\(", None, "medium", "app.launchURL: mở URL ngoài"),
    (r"\bapp\.execMenuItem\s*\(", None, "medium", "app.execMenuItem: thực thi mục menu"),
    (r"\bapp\.openDoc\s*\(", None, "medium", "app.openDoc: mở tài liệu khác"),
    (r"\b(?:this\.)?(?:mailDoc|mailForm)\s*\(", None, "medium", "mailDoc/mailForm: gửi tài liệu qua email"),
    (r"\b(?:this\.)?submitForm\s*\(", None, "medium", "submitForm: gửi dữ liệu ra ngoài"),
    (r"\bSOAP\.(?:request|connect)\s*\(|\bNet\.HTTP\b", None, "medium", "Truy cập mạng từ JavaScript"),
    (r"\bapp\.(?:setTimeOut|setInterval)\s*\(", None, "low", "Hẹn giờ thực thi (thường dùng để trì hoãn payload)"),
]
_DANGEROUS_COMPILED = [(re.compile(p), cve, sev, desc) for p, cve, sev, desc in DANGEROUS_APIS]

_HEAP_SPRAY_PATTERNS = [
    re.compile(r"0x0c0c0c0c|0x0c0c|%u0c0c|\\u0c0c", re.I),
    re.compile(r"%u9090|\\u9090|\\x90\\x90\\x90\\x90|0x90909090", re.I),
]
_SPRAY_LOOP = re.compile(r"while\s*\(\s*\w+\.length\s*[<>]=?\s*[\w.+*()<>\s]+\)\s*\{?\s*\w+\s*\+=\s*\w+", re.I)
_ARRAY_ALLOC = re.compile(r"new\s+Array\s*\(", re.I)


def extract_iocs(text: str) -> Dict[str, List[str]]:
    urls = []
    for u in URL_RE.findall(text):
        u = u.rstrip(".,;)")
        if u not in urls:
            urls.append(u)
    ips = []
    for ip in IP_RE.findall(text):
        if ip not in ips and not ip.startswith(("0.", "255.")):
            ips.append(ip)
    return {"urls": urls[:50], "ips": ips[:50]}


def find_dangerous_apis(text: str) -> List[dict]:
    hits = []
    for rx, cve, sev, desc in _DANGEROUS_COMPILED:
        m = rx.search(text)
        if m:
            hits.append({"api": m.group(0).strip(" ("), "cve": cve, "severity": sev, "description": desc})
    return hits


def detect_heap_spray(text: str) -> bool:
    nop = any(p.search(text) for p in _HEAP_SPRAY_PATTERNS)
    loop = bool(_SPRAY_LOOP.search(text)) and bool(_ARRAY_ALLOC.search(text))
    return nop and loop or (loop and "length" in text and "unescape" in text.lower())


def analyze_code(code: str) -> dict:
    """Giải mã + trích IoC + nhận diện API khai thác/heap spray cho một đoạn JS."""
    deob = deobfuscate(code)
    both = f"{code}\n{deob['deobfuscated']}"
    return {
        **deob,
        "iocs": extract_iocs(both),
        "dangerous_apis": find_dangerous_apis(both),
        "heap_spray": detect_heap_spray(both),
    }
