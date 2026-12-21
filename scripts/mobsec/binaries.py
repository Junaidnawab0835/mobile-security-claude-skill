"""Small readers for native binaries and signing certificates, for the resilience check.

ELF (Android .so): symbol table and DWARF sections left in, text relocations (code that is not
position independent), and whether the stack protector is imported.
Mach-O (iOS): PIE flag, stack protector and ARC imports, and debug (stab) symbols.
Certificates: public key type and size from the DER bytes of a signing certificate.
Only the Python standard library is used.
"""
import struct

# ----------------------------------------------------------------------------- ELF

_C_MARKERS = (b"memcpy", b"strcpy", b"strlen", b"malloc", b"sprintf", b"strcat", b"memmove")


def elf_info(data):
    """Return a dict describing an ELF shared object, or None if it is not ELF."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return None
    is64 = data[4] == 2
    if data[5] != 1:
        return None  # only little-endian, which every Android ABI is
    try:
        if is64:
            e_type, = struct.unpack_from("<H", data, 16)
            e_shoff, = struct.unpack_from("<Q", data, 40)
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
        else:
            e_type, = struct.unpack_from("<H", data, 16)
            e_shoff, = struct.unpack_from("<I", data, 32)
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 46)
    except struct.error:
        return None
    info = {"type": e_type, "symtab": False, "debug_info": False, "textrel": False, "stack_chk": False, "c_code": False, "sections": 0}
    if not e_shoff or e_shoff + e_shnum * e_shentsize > len(data) or e_shnum > 4096:
        return info
    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if is64:
            name, stype, flags, addr, offset, size, link, sinfo, align, entsize = struct.unpack_from("<IIQQQQIIQQ", data, off)
        else:
            name, stype, flags, addr, offset, size, link, sinfo, align, entsize = struct.unpack_from("<IIIIIIIIII", data, off)
        sections.append({"name_off": name, "type": stype, "offset": offset, "size": size, "link": link, "entsize": entsize})
    info["sections"] = len(sections)
    if e_shstrndx < len(sections):
        shstr = sections[e_shstrndx]
        table = data[shstr["offset"]: shstr["offset"] + shstr["size"]]
        for s in sections:
            end = table.find(b"\x00", s["name_off"])
            s["name"] = table[s["name_off"]: end].decode("latin-1", "replace") if end != -1 else ""
    names = {s.get("name", "") for s in sections}
    info["symtab"] = ".symtab" in names
    info["debug_info"] = bool(names & {".debug_info", ".debug_line", ".zdebug_info"})
    for s in sections:
        if s.get("name") == ".dynamic":
            step = 16 if is64 else 8
            fmt = "<qQ" if is64 else "<iI"
            for p in range(s["offset"], min(len(data), s["offset"] + s["size"]), step):
                tag, val = struct.unpack_from(fmt, data, p)
                if tag == 0:
                    break
                if tag == 0x16 or (tag == 0x1e and val & 0x4):  # DT_TEXTREL, or DT_FLAGS with DF_TEXTREL
                    info["textrel"] = True
        if s.get("name") == ".dynstr":
            dynstr = data[s["offset"]: s["offset"] + s["size"]]
            info["stack_chk"] = b"__stack_chk_fail" in dynstr or b"__stack_chk_guard" in dynstr
            info["c_code"] = any(m + b"\x00" in dynstr for m in _C_MARKERS)
    return info


# ----------------------------------------------------------------------------- Mach-O

MH_PIE = 0x200000
LC_SYMTAB = 0x2
LC_CODE_SIGNATURE = 0x1d
CS_SUPERBLOB = 0xfade0cc0
CS_CODEDIRECTORY = 0xfade0c02
CSSLOT_ENTITLEMENTS = 5
CSSLOT_DER_ENTITLEMENTS = 7


def code_signature(data, base, dataoff, datasize):
    """Read the CodeDirectory version and which entitlement blobs a Mach-O code signature holds."""
    start = base + dataoff
    blob = data[start: start + datasize]
    if len(blob) < 12 or struct.unpack_from(">I", blob, 0)[0] != CS_SUPERBLOB:
        return None
    count = struct.unpack_from(">I", blob, 8)[0]
    info = {"cd_version": None, "entitlements": False, "der_entitlements": False}
    for i in range(min(count, 64)):
        if 12 + i * 8 + 8 > len(blob):
            break
        slot, off = struct.unpack_from(">II", blob, 12 + i * 8)
        if slot == CSSLOT_ENTITLEMENTS:
            info["entitlements"] = True
        elif slot == CSSLOT_DER_ENTITLEMENTS:
            info["der_entitlements"] = True
        if off + 12 <= len(blob) and struct.unpack_from(">I", blob, off)[0] == CS_CODEDIRECTORY:
            v = struct.unpack_from(">I", blob, off + 8)[0]
            info["cd_version"] = max(info["cd_version"] or 0, v)
    return info


def _macho_slice(data):
    if len(data) < 32:
        return None
    magic = struct.unpack_from(">I", data, 0)[0]
    if magic in (0xcafebabe, 0xcafebabf):
        nfat = struct.unpack_from(">I", data, 4)[0]
        best = None
        wide = magic == 0xcafebabf
        for i in range(min(nfat, 8)):
            if wide:
                cputype, _, off = struct.unpack_from(">IIQ", data, 8 + i * 32)
            else:
                cputype, _, off = struct.unpack_from(">III", data, 8 + i * 20)
            if best is None or cputype == 0x0100000c:
                best = off
        return best
    return 0


def macho_info(data):
    """Return a dict for the arm64 slice of a Mach-O binary, or None if it is not Mach-O."""
    base = _macho_slice(data)
    if base is None or base + 32 > len(data):
        return None
    magic = struct.unpack_from("<I", data, base)[0]
    if magic == 0xfeedfacf:
        hdr = 32
    elif magic == 0xfeedface:
        hdr = 28
    else:
        return None
    filetype, ncmds, sizeofcmds, flags = struct.unpack_from("<IIII", data, base + 12)
    info = {"filetype": filetype, "pie": bool(flags & MH_PIE), "stack_chk": False, "arc": False, "objc": False, "stabs": 0, "imports": 0, "signature": None}
    p = base + hdr
    for _ in range(min(ncmds, 400)):
        if p + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from("<II", data, p)
        if cmd == LC_SYMTAB and p + 24 <= len(data):
            symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", data, p + 8)
            nl = 16 if magic == 0xfeedfacf else 12
            strtab = data[base + stroff: base + stroff + strsize]
            for i in range(min(nsyms, 400000)):
                o = base + symoff + i * nl
                if o + nl > len(data):
                    break
                n_strx, n_type = struct.unpack_from("<IB", data, o)
                if n_type & 0xe0:
                    info["stabs"] += 1
                    continue
                if (n_type & 0x0e) == 0 and (n_type & 0x01):  # undefined external: an import
                    info["imports"] += 1
                    end = strtab.find(b"\x00", n_strx)
                    name = strtab[n_strx:end] if end != -1 else b""
                    if name in (b"___stack_chk_fail", b"___stack_chk_guard"):
                        info["stack_chk"] = True
                    elif name in (b"_objc_release", b"_objc_retainAutoreleasedReturnValue", b"_objc_storeStrong", b"_swift_release"):
                        info["arc"] = True
                    elif name == b"_objc_msgSend":
                        info["objc"] = True
        if cmd == LC_CODE_SIGNATURE and p + 16 <= len(data):
            dataoff, datasize = struct.unpack_from("<II", data, p + 8)
            info["signature"] = code_signature(data, base, dataoff, datasize)
        if cmdsize == 0:
            break
        p += cmdsize
    return info


# ----------------------------------------------------------------------------- certificates

_OID_RSA = bytes.fromhex("06092a864886f70d010101")
_OID_EC = bytes.fromhex("06072a8648ce3d0201")
_OID_DSA = bytes.fromhex("06072a8648ce380401")


def _der_len(data, p):
    first = data[p]
    if first < 0x80:
        return first, p + 1
    n = first & 0x7f
    if n == 0 or n > 4 or p + 1 + n > len(data):
        return None, p
    return int.from_bytes(data[p + 1: p + 1 + n], "big"), p + 1 + n


def public_key_info(der):
    """Find the first subject public key in DER bytes. Returns {"type": "RSA"|"EC"|"DSA", "bits": int or None} or None."""
    i = der.find(_OID_RSA)
    if i != -1:
        p = i + len(_OID_RSA)
        if der[p:p + 2] == b"\x05\x00":
            p += 2
        # BIT STRING containing SEQUENCE { INTEGER modulus, INTEGER exponent }
        for _ in range(4):
            if p >= len(der):
                break
            if der[p] == 0x03:
                ln, p2 = _der_len(der, p + 1)
                if ln is None:
                    break
                p = p2 + 1  # skip the unused-bits byte
                if der[p] != 0x30:
                    break
                _, p = _der_len(der, p + 1)
                if der[p] != 0x02:
                    break
                mlen, p = _der_len(der, p + 1)
                if mlen is None:
                    break
                modulus = der[p:p + mlen].lstrip(b"\x00")
                return {"type": "RSA", "bits": len(modulus) * 8 - (8 - modulus[0].bit_length()) if modulus else None}
            p += 1
        return {"type": "RSA", "bits": None}
    if der.find(_OID_EC) != -1:
        return {"type": "EC", "bits": None}
    if der.find(_OID_DSA) != -1:
        return {"type": "DSA", "bits": None}
    return None
