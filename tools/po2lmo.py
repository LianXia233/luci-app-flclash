#!/usr/bin/env python3
"""Cross-platform LuCI .lmo compiler (pure Python 3 stdlib, Windows / Linux / macOS).

Produces the exact binary layout of OpenWrt's official ``po2lmo`` tool and hashes
keys the way runtime ``lmo_translate()`` looks them up (``lmo_canon_hash``):

Binary layout (no file header, little- or big-endian handled explicitly):
  1. All value strings concatenated starting at offset 0, each NUL-padded to a
     multiple of 4 bytes. The first entry is the ``Plural-Forms`` value string
     (the text after ``"Plural-Forms: "``, e.g. ``nplurals=1; plural=0;``).
  2. Index entries sorted ascending by ``key_id``: 16-byte big-endian records of
     ``(key_id, val_id, offset, length)``. For non-plural entries ``val_id`` is 1;
     the ``Plural-Forms`` entry uses ``key_id = 0, val_id = 0``.
  3. One trailing 4-byte big-endian uint32 holding ``idx_offset`` (byte offset
     where the index begins).

Hashing (``lmo.c``):
  - Paul Hsieh SuperFastHash with ``init = len(canonical_key_bytes)`` and exact
    signed-char handling in ``rem == 1`` / ``rem == 3`` tail cases.
  - ``lmo_canon_hash`` collapses runs of ASCII whitespace to a single space and
    strips leading/trailing whitespace before hashing. Runtime lookup uses this
    exact hash, so entries whose ``msgid`` contains odd spacing still resolve.
  - Entries where ``key_id == val_hash`` (``msgstr == msgid``) are omitted like
    ``po2lmo.c`` does; untranslated msgids fall back to the msgid at runtime.

Usage:
  python3 tools/po2lmo.py luci-app-flclash/po/zh_Hans/flclash.po \
      luci-app-flclash/root/usr/lib/lua/luci/i18n/flclash.zh-cn.lmo
"""

import argparse
import ast
import struct
from pathlib import Path

M32 = 0xFFFFFFFF
ASCII_WS = frozenset(b" \t\n\r\v\f")


def sfh_hash(data: bytes, init: int) -> int:
    length = len(data)
    if length <= 0:
        return 0
    h = init & M32
    rem = length & 3
    i = 0
    for _ in range(length >> 2):
        g0 = data[i] | (data[i + 1] << 8)
        g2 = data[i + 2] | (data[i + 3] << 8)
        h = (h + g0) & M32
        tmp = (((g2 << 11) & M32) ^ h) & M32
        h = (((h << 16) & M32) ^ tmp) & M32
        i += 4
        h = (h + (h >> 11)) & M32
    if rem == 3:
        s2 = data[i + 2] if data[i + 2] < 128 else data[i + 2] - 256
        h = (h + (data[i] | (data[i + 1] << 8))) & M32
        h = (h ^ ((h << 16) & M32)) & M32
        h = (h ^ ((s2 << 18) & M32)) & M32
        h = (h + (h >> 11)) & M32
    elif rem == 2:
        h = (h + (data[i] | (data[i + 1] << 8))) & M32
        h = (h ^ ((h << 11) & M32)) & M32
        h = (h + (h >> 17)) & M32
    elif rem == 1:
        s0 = data[i] if data[i] < 128 else data[i] - 256
        h = (h + s0) & M32
        h = (h ^ ((h << 10) & M32)) & M32
        h = (h + (h >> 1)) & M32
    h = (h ^ ((h << 3) & M32)) & M32
    h = (h + (h >> 5)) & M32
    h = (h ^ ((h << 4) & M32)) & M32
    h = (h + (h >> 17)) & M32
    h = (h ^ ((h << 25) & M32)) & M32
    h = (h + (h >> 6)) & M32
    return h


def canon_bytes(s: str) -> bytes:
    out = bytearray()
    prev_ws = True
    for b in s.encode("utf-8"):
        if b in ASCII_WS:
            if not prev_ws:
                out.append(0x20)
            prev_ws = True
        else:
            out.append(b)
            prev_ws = False
    if out and out[-1] == 0x20:
        out.pop()
    return bytes(out)


def lmo_canon_hash(msgid: str, ctx: str = None, plural: int = -1) -> int:
    buf = bytearray()
    if ctx:
        buf.extend(canon_bytes(ctx))
        buf.append(1)
    buf.extend(canon_bytes(msgid))
    if plural > -1:
        buf.extend(("\x02%d" % plural).encode("ascii"))
    return sfh_hash(bytes(buf), len(buf))


def parse_po(text: str):
    entries = []
    cur = None
    field = None

    def unq(s: str) -> str:
        s = s.strip()
        return ast.literal_eval(s) if s.startswith('"') and s.endswith('"') else ""

    def flush():
        nonlocal cur, field
        if cur is not None and (cur["msgid"] or cur["msgstr"] or cur["msgstr_plural"]):
            entries.append(cur)
        cur = None
        field = None

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            flush()
            continue
        if line.startswith("msgctxt"):
            flush()
            cur = {"msgid": "", "msgstr": "", "msgctxt": "", "plural": None, "msgstr_plural": {}}
            field = "msgctxt"
            cur["msgctxt"] = unq(line[7:])
        elif line.startswith("msgid_plural"):
            if cur is None:
                cur = {"msgid": "", "msgstr": "", "msgctxt": "", "plural": None, "msgstr_plural": {}}
            field = "msgid_plural"
            cur["plural"] = unq(line[12:])
        elif line.startswith("msgid"):
            if cur is not None and cur["msgid"] and (cur["msgstr"] or cur["msgstr_plural"]):
                flush()
            if cur is None:
                cur = {"msgid": "", "msgstr": "", "msgctxt": "", "plural": None, "msgstr_plural": {}}
            field = "msgid"
            cur["msgid"] = unq(line[5:])
        elif line.startswith("msgstr["):
            if cur is None:
                cur = {"msgid": "", "msgstr": "", "msgctxt": "", "plural": None, "msgstr_plural": {}}
            idx = int(line.split("[", 1)[1].split("]", 1)[0])
            field = ("pl", idx)
            cur["msgstr_plural"][idx] = unq(line.split("]", 1)[1])
        elif line.startswith("msgstr"):
            if cur is None:
                cur = {"msgid": "", "msgstr": "", "msgctxt": "", "plural": None, "msgstr_plural": {}}
            field = "msgstr"
            cur["msgstr"] = unq(line[6:])
        elif line.startswith('"') and cur is not None and field is not None:
            val = unq(line)
            if isinstance(field, tuple):
                cur["msgstr_plural"][field[1]] = cur["msgstr_plural"].get(field[1], "") + val
            else:
                cur[field] = cur.get(field, "") + val
    flush()
    return entries


def build_lmo(po_text: str) -> bytes:
    strings = bytearray()
    index = []
    seen_keys = set()
    plural_written = False

    def append_str(s: str) -> tuple:
        fb = s.encode("utf-8")
        offset = len(strings)
        strings.extend(fb)
        strings.extend(b"\x00" * ((4 - (len(fb) % 4)) % 4))
        return offset, len(fb)

    for e in parse_po(po_text):
        msgid = e["msgid"]
        ctx = e["msgctxt"] or None
        if msgid:
            pmap = e["msgstr_plural"] or {}
            plural_num = max(pmap.keys()) if pmap else 0
            is_plural = bool(pmap or e["plural"] is not None)
            for k in range(0, plural_num + 1):
                val = pmap.get(k, "") if pmap else e["msgstr"]
                if not val:
                    continue
                key_id = lmo_canon_hash(msgid, ctx, k if is_plural else -1)
                val_hash = sfh_hash(val.encode("utf-8"), len(val.encode("utf-8")))
                if key_id in (0, val_hash) or key_id in seen_keys:
                    continue
                seen_keys.add(key_id)
                off, ln = append_str(val)
                index.append((key_id, plural_num + 1 if pmap else 1, off, ln))
        elif e["msgstr"] and not plural_written:
            for line in e["msgstr"].split("\n"):
                if line.lower().startswith("plural-forms: "):
                    off, ln = append_str(line[14:])
                    index.append((0, 0, off, ln))
                    plural_written = True
                    break

    if not plural_written:
        raise ValueError("PO file has no 'Plural-Forms:' header value in msgid \"\" msgstr")

    index.sort(key=lambda x: x[0])
    for i in range(len(index) - 1):
        if index[i][0] >= index[i + 1][0]:
            raise ValueError(f"duplicate key_id {index[i][0]:#x} from hash collision")

    idx_offset = len(strings)
    out = bytearray(strings)
    for kid, vid, off, ln in index:
        out.extend(struct.pack(">IIII", kid, vid, off, ln))
    out.extend(struct.pack(">I", idx_offset))
    return bytes(out)


def main() -> int:
    ap = argparse.ArgumentParser(description="Compile a gettext .po file into LuCI binary .lmo format")
    ap.add_argument("po", type=Path, help="input .po file")
    ap.add_argument("lmo", type=Path, help="output .lmo file")
    args = ap.parse_args()

    # Always read text with normalized LF; write binary explicitly (cross-platform).
    text = args.po.read_bytes().decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    blob = build_lmo(text)
    args.lmo.parent.mkdir(parents=True, exist_ok=True)
    args.lmo.write_bytes(blob)
    print(f"wrote {args.lmo} ({len(blob)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
