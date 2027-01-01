"""Patch BiliNest TV APK: minSdkVersion 22 -> 21 in binary AndroidManifest.xml, strip old v1 signature."""
import os
import struct
import sys
import zipfile


def iter_chunks(buf):
    pos = 8  # skip ResXMLTree header
    n = len(buf)
    while pos + 8 <= n:
        ctype, hsize, csize = struct.unpack_from("<HHI", buf, pos)
        if csize <= 0:
            break
        yield pos, ctype, hsize, csize
        pos += csize


def parse_strings(buf, off):
    ctype, hsize, csize = struct.unpack_from("<HHI", buf, off)
    count, style_count, flags, strings_start, styles_start = struct.unpack_from("<IIIII", buf, off + 8)
    offsets = struct.unpack_from("<%dI" % count, buf, off + hsize)
    out = []
    for o in offsets:
        p = off + strings_start + o
        if flags & (1 << 8):  # UTF-8 pool
            n = buf[p]; p += 1
            if n & 0x80:
                n = ((n & 0x7F) << 8) | buf[p]; p += 1
            n2 = buf[p]; p += 1
            if n2 & 0x80:
                n2 = ((n2 & 0x7F) << 8) | buf[p]; p += 1
            out.append(buf[p:p + n].decode("utf-8", "replace"))
        else:  # UTF-16 pool
            n = struct.unpack_from("<H", buf, p)[0]; p += 2
            if n & 0x8000:
                n2 = struct.unpack_from("<H", buf, p)[0]; p += 2
                n = ((n & 0x7FFF) << 16) | n2
            out.append(buf[p:p + 2 * n].decode("utf-16-le", "replace"))
    return out


def patch_axml(buf):
    buf = bytearray(buf)
    strings = []
    patched = False
    for pos, ctype, hsize, csize in iter_chunks(buf):
        if ctype == 0x0001:
            strings = parse_strings(buf, pos)
        elif ctype == 0x0102:  # RES_XML_START_ELEMENT_TYPE
            ext = pos + hsize
            ns_idx, name_idx = struct.unpack_from("<II", buf, ext)
            name = strings[name_idx] if name_idx < len(strings) else ""
            if name != "uses-sdk":
                continue
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", buf, ext + 8)
            for i in range(attr_count):
                a = ext + attr_start + i * attr_size
                a_ns, a_name, a_raw = struct.unpack_from("<III", buf, a)
                aname = strings[a_name] if a_name < len(strings) else ""
                tsize, res0, dtype, data = struct.unpack_from("<HBBI", buf, a + 12)
                if aname == "minSdkVersion":
                    print("  found minSdkVersion =", data, "dtype=0x%x" % dtype, "at offset", a + 16)
                    if dtype != 0x10:
                        raise SystemExit("minSdkVersion is not TYPE_INT_DEC")
                    if data == 21:
                        patched = True
                    elif data == 22:
                        struct.pack_into("<I", buf, a + 16, 21)
                        patched = True
                    else:
                        raise SystemExit("unexpected minSdkVersion %d" % data)
    if not patched:
        raise SystemExit("minSdkVersion attribute not found")
    return bytes(buf)


def is_old_signature(entry_name):
    if not entry_name.startswith("META-INF/"):
        return False
    return entry_name.upper().rsplit(".", 1)[-1] in ("SF", "RSA", "DSA", "EC", "MF")


def main(src, dst):
    zin = zipfile.ZipFile(src)
    manifest = zin.read("AndroidManifest.xml")
    print("patching AndroidManifest.xml (%d bytes)" % len(manifest))
    new_manifest = patch_axml(manifest)

    zout = zipfile.ZipFile(dst, "w")
    dropped = []
    for info in zin.infolist():
        if is_old_signature(info.filename):
            dropped.append(info.filename)
            continue
        data = new_manifest if info.filename == "AndroidManifest.xml" else zin.read(info.filename)
        zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
        zi.compress_type = info.compress_type
        zi.external_attr = info.external_attr
        zi.internal_attr = info.internal_attr
        zi.create_system = info.create_system
        zout.writestr(zi, data)
    zout.close()
    print("dropped old signature entries:", dropped)
    print("wrote %s (%d bytes)" % (dst, os.path.getsize(dst)))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
