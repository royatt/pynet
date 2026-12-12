#!/usr/bin/env python3
"""Generate ``tests/wifi_vectors.py`` from the authoritative RFC test vectors.

The pynet Wi-Fi mock must be byte-exact against the published CCM (RFC 3610)
and AES Key Wrap (RFC 3394) vectors.  Rather than transcribing hex by hand
(and risking a typo that silently weakens the test), this tool parses the
vectors straight out of the RFC text and emits a committed Python module.

Sources (re-download if the vectors ever need regenerating):
  * RFC 3610 -- https://www.rfc-editor.org/rfc/rfc3610.txt
  * RFC 3394 -- https://www.rfc-editor.org/rfc/rfc3394.txt

Usage::

    uv run python tools/gen_wifi_vectors.py [rfc3610.txt] [rfc3394.txt]

The generated file is deterministic; re-running it over the same inputs is a
no-op.  The RFC text files are *build inputs only* -- the generated module is
what the test suite imports, so the suite stays self-contained.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RFC3610 = Path("/tmp/opencode/rfc3610.txt")
DEFAULT_RFC3394 = Path("/tmp/opencode/rfc3394.txt")
OUTPUT = REPO_ROOT / "tests" / "wifi_vectors.py"

HEX2 = re.compile(r"[0-9A-Fa-f]{2}")


# ---------------------------------------------------------------------------
# RFC 3610 (CCM) parsing
# ---------------------------------------------------------------------------

def _hex_tokens(text: str) -> list[str]:
    """Return every whitespace-separated 2-digit hex token in *text*."""
    return [t for t in text.split() if HEX2.fullmatch(t)]


def _is_hex_data_line(line: str) -> bool:
    """True if the whole line is just whitespace-separated hex bytes.

    Labelled trace lines (``CBC IV in:``, ``After xor:``, ``CTR[0001]:``,
    page headers, ...) all fail this because they contain a colon and/or
    non-hex letters, so they are never mistaken for packet data.
    """
    s = line.strip()
    if not s:
        return False
    return bool(re.fullmatch(r"[0-9A-Fa-f]{2}(?:\s+[0-9A-Fa-f]{2})*", s))


def _after_marker(line: str, marker: str) -> str | None:
    idx = line.find(marker)
    if idx < 0:
        return None
    return line[idx + len(marker):]


def parse_ccm_vectors(text: str) -> list[dict]:
    """Parse all ``Packet Vector #N`` blocks from RFC 3610 text."""
    starts = list(re.finditer(r"=+\s*Packet Vector #(\d+)\s*=+", text))
    if not starts:
        raise ValueError("no 'Packet Vector #N' markers found in RFC 3610 text")

    vectors: list[dict] = []
    for i, m in enumerate(starts):
        block = text[m.end(): starts[i + 1].start() if i + 1 < len(starts) else len(text)]
        vec_num = int(m.group(1))

        key: bytes | None = None
        nonce: bytes | None = None
        mac: bytes | None = None
        input_total: int | None = None
        header_n: int | None = None
        output_total: int | None = None
        input_hex: list[str] = []
        output_hex: list[str] = []
        section: str | None = None

        for line in block.splitlines():
            if key is None and (tail := _after_marker(line, "AES Key")) is not None \
                    and "AES Key" in line:
                key = bytes.fromhex("".join(_hex_tokens(tail)))
                continue
            if nonce is None and "Nonce" in line and "=" in line:
                nonce = bytes.fromhex("".join(_hex_tokens(line.split("=", 1)[1])))
                continue
            if (mm := re.search(
                    r"Total packet length = (\d+)\.\s*\[Input with (\d+) cleartext header octets\]",
                    line)):
                input_total, header_n = int(mm.group(1)), int(mm.group(2))
                section = "input"
                continue
            if (mm := re.search(
                    r"Total packet length = (\d+)\.\s*\[Authenticated and Encrypted Output\]",
                    line)):
                output_total = int(mm.group(1))
                section = "output"
                continue
            if "CBC-MAC" in line and ":" in line:
                mac = bytes.fromhex("".join(_hex_tokens(line.split(":", 1)[1])))
                continue
            if _is_hex_data_line(line):
                toks = _hex_tokens(line)
                if section == "input":
                    input_hex.extend(toks)
                elif section == "output":
                    output_hex.extend(toks)
                continue
            # Labelled trace lines are deliberately ignored.

        if None in (key, nonce, mac, input_total, header_n, output_total):
            raise ValueError(f"vector #{vec_num}: incomplete parse "
                             f"(key={key is not None}, nonce={nonce is not None}, "
                             f"mac={mac is not None}, in={input_total}, out={output_total})")

        packet = bytes.fromhex("".join(input_hex))
        output = bytes.fromhex("".join(output_hex))
        aad = packet[:header_n]
        plaintext = packet[header_n:]

        # Consistency checks -- fail loudly rather than emit a wrong vector.
        assert len(packet) == input_total, f"vector #{vec_num}: packet/input length mismatch"
        assert len(output) == output_total, f"vector #{vec_num}: output length mismatch"
        assert len(aad) + len(plaintext) == input_total
        assert len(output) == len(aad) + len(plaintext) + len(mac), \
            f"vector #{vec_num}: output != aad||ct||tag"
        assert len(key) in (16, 24, 32), f"vector #{vec_num}: bad key length {len(key)}"
        assert len(nonce) <= 15, f"vector #{vec_num}: nonce too long"

        l_field = 15 - len(nonce)          # nonce = 15 - L octets
        assert 2 <= l_field <= 8, f"vector #{vec_num}: bad L {l_field}"
        assert len(plaintext) < (1 << (8 * l_field)), \
            f"vector #{vec_num}: message does not fit in L={l_field} length field"

        vectors.append({
            "num": vec_num,
            "key": key,
            "nonce": nonce,
            "aad": aad,
            "plaintext": plaintext,
            "mac": mac,                    # raw CBC-MAC value T (pre tag-mask)
            "output": output,              # aad || ciphertext || tag
            "l_field": l_field,
            "tag_len": len(mac),
        })

    if len(vectors) != 24:
        raise ValueError(f"expected 24 RFC 3610 vectors, parsed {len(vectors)}")
    return vectors


# ---------------------------------------------------------------------------
# RFC 3394 (AES Key Wrap) parsing
# ---------------------------------------------------------------------------

def _read_label_value(lines: list[str], idx: int, label: str) -> bytes:
    """Read ``label: <hex>`` where the hex may be on the label line or the next."""
    line = lines[idx]
    val = line.split(":", 1)[1].strip()
    if not val:
        val = lines[idx + 1].strip()
    if not re.fullmatch(r"[0-9A-Fa-f]+", val):
        raise ValueError(f"line {idx}: '{label}' value is not hex: {val!r}")
    return bytes.fromhex(val)


def _collect_ciphertext(lines: list[str], idx: int) -> bytes:
    """Collect the wrapped ciphertext starting at *idx* (plus continuations)."""
    groups: list[str] = []
    i = idx
    while i < len(lines):
        s = lines[i].strip()
        if i == idx:
            s = re.sub(r"^Ciphertext:?\s*", "", s)
        else:
            if not s:
                break
            if not re.fullmatch(r"[0-9A-Fa-f]+(?:\s+[0-9A-Fa-f]+)*", s):
                break
        groups.extend(s.split())
        i += 1
    return bytes.fromhex("".join(groups))


def parse_kwp_vectors(text: str) -> list[dict]:
    """Parse the six ``4.x Wrap ...`` test vectors from RFC 3394 text."""
    headers = list(re.finditer(r"^4\.([1-6])\s+Wrap\b", text, re.M))
    if len(headers) != 6:
        raise ValueError(f"expected 6 RFC 3394 vector headers, found {len(headers)}")

    vectors: list[dict] = []
    for i, m in enumerate(headers):
        block = text[m.end(): headers[i + 1].start() if i + 1 < len(headers) else len(text)]
        lines = block.splitlines()
        num = int(m.group(1))

        try:
            wrap_idx = next(j for j, l in enumerate(lines) if l.strip() == "Wrap:")
        except StopIteration:
            raise ValueError(f"KWP 4.{num}: no 'Wrap:' section") from None
        try:
            unwrap_idx = next(j for j, l in enumerate(lines)
                              if j > wrap_idx and l.strip() == "Unwrap:")
        except StopIteration:
            raise ValueError(f"KWP 4.{num}: no 'Unwrap:' section") from None

        kek: bytes | None = None
        keydata: bytes | None = None
        for j in range(wrap_idx):
            s = lines[j].strip()
            if s.startswith("KEK:"):
                kek = _read_label_value(lines, j, "KEK")
            elif s.startswith("Key Data:"):
                keydata = _read_label_value(lines, j, "Key Data")
        if kek is None or keydata is None:
            raise ValueError(f"KWP 4.{num}: missing KEK/Key Data in Input section")

        try:
            ct_idx = next(j for j in range(wrap_idx, unwrap_idx)
                          if lines[j].strip().startswith("Ciphertext"))
        except StopIteration:
            raise ValueError(f"KWP 4.{num}: no Ciphertext line between Wrap and Unwrap") from None
        ciphertext = _collect_ciphertext(lines, ct_idx)

        assert len(kek) in (16, 24, 32), f"KWP 4.{num}: bad KEK length {len(kek)}"
        assert len(keydata) % 8 == 0 and len(keydata) > 0, \
            f"KWP 4.{num}: bad Key Data length {len(keydata)}"
        assert len(ciphertext) == len(keydata) + 8, \
            f"KWP 4.{num}: ciphertext {len(ciphertext)} != keydata+8"

        vectors.append({
            "num": num,
            "kek": kek,
            "plaintext": keydata,
            "ciphertext": ciphertext,
        })
    return vectors


# ---------------------------------------------------------------------------
# Emission
# ---------------------------------------------------------------------------

def _fmt_vec(entry: dict, fields: tuple[str, ...]) -> str:
    lines = ["    {"]
    for f in fields:
        if f in ("num", "l_field", "tag_len"):
            lines.append(f'        "{f}": {entry[f]},')
        else:
            lines.append(f'        "{f}": bytes.fromhex("{entry[f].hex().upper()}"),')
    lines.append("    },")
    return "\n".join(lines)


def render(vectors_ccm: list[dict], vectors_kwp: list[dict]) -> str:
    out: list[str] = []
    out.append('# Auto-generated by tools/gen_wifi_vectors.py -- do not edit by hand.')
    out.append('#')
    out.append('# Source vectors:')
    out.append('#   RFC 3610 (Counter with CBC-MAC): https://www.rfc-editor.org/rfc/rfc3610.txt')
    out.append('#   RFC 3394 (AES Key Wrap):         https://www.rfc-editor.org/rfc/rfc3394.txt')
    out.append('#')
    out.append('# Regenerate with:  uv run python tools/gen_wifi_vectors.py')
    out.append('')
    out.append('"""Byte-exact crypto test vectors parsed from RFC 3610 and RFC 3394."""')
    out.append('')
    out.append('# Each CCM vector: key/nonce/aad/plaintext in, mac (raw CBC-MAC T) and')
    out.append('# output (aad || ciphertext || tag) out.  l_field = L (message-length')
    out.append('# field size, nonce = 15 - L), tag_len = M (authentication tag size).')
    out.append('CCM_VECTORS = [')
    for v in vectors_ccm:
        out.append(_fmt_vec(v, ("num", "key", "nonce", "aad", "plaintext",
                                "mac", "output", "l_field", "tag_len")))
    out.append(']')
    out.append('')
    out.append('# Each KWP vector: kek + plaintext in, ciphertext out.')
    out.append('KWP_VECTORS = [')
    for v in vectors_kwp:
        out.append(_fmt_vec(v, ("num", "kek", "plaintext", "ciphertext")))
    out.append(']')
    out.append('')
    return "\n".join(out)


def main(argv: list[str]) -> int:
    rfc3610_path = Path(argv[1]) if len(argv) > 1 else DEFAULT_RFC3610
    rfc3394_path = Path(argv[2]) if len(argv) > 2 else DEFAULT_RFC3394

    for p in (rfc3610_path, rfc3394_path):
        if not p.is_file():
            print(f"error: RFC text file not found: {p}", file=sys.stderr)
            print("re-download it, e.g.:", file=sys.stderr)
            print(f"  curl -o {p} https://www.rfc-editor.org/rfc/{p.name}", file=sys.stderr)
            return 1

    ccm = parse_ccm_vectors(rfc3610_path.read_text())
    kwp = parse_kwp_vectors(rfc3394_path.read_text())
    content = render(ccm, kwp)

    OUTPUT.write_text(content)
    print(f"wrote {OUTPUT} ({len(ccm)} CCM vectors, {len(kwp)} KWP vectors)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
