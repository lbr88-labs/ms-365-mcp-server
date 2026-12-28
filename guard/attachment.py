"""One local, isolated PDF inspection. Never write parser diagnostics or text to disk."""
import codecs
import ctypes as c
import io
import json
import logging
import os
import re
import resource
import sys

if sys.platform != 'linux' or not sys.flags.isolated or set(os.environ) - {'LC_CTYPE'}:
    raise RuntimeError()
sys.path.insert(0, sys.argv[1])
import pypdf
import pypdf.filters
# These helpers are otherwise loaded lazily while parsing untrusted streams.
import pypdf.generic._image_inline
import pypdf._codecs._codecs
from pypdf.generic import IndirectObject

if pypdf.__version__ != '7.4.2':
    raise RuntimeError()
logging.disable(logging.CRITICAL)
# Resolve text codecs, including the predefined CMaps, before disabling file access.
for codec in ('charmap', 'utf-16-be', 'utf-16-le', 'cp1252', 'latin1', 'mac_roman',
              'utf-8', 'ascii', 'gbk', 'gb2312', 'gb18030', 'cp950', 'cp932'):
    codecs.lookup(codec)

def isolate():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (4, 4))
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    lib = c.CDLL('libseccomp.so.2')
    lib.seccomp_init.restype = c.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [c.c_char_p]
    class Comparison(c.Structure):
        _fields_ = [('arg', c.c_uint), ('op', c.c_int), ('a', c.c_uint64), ('b', c.c_uint64)]
    ctx = c.c_void_p(lib.seccomp_init(c.c_uint32(0x80000000)))
    if not ctx:
        raise RuntimeError()
    # Anonymous, non-executable allocations only. No file, network or process APIs.
    for name in ('read', 'write', 'brk', 'mmap', 'munmap', 'mremap', 'exit', 'exit_group'):
        nr = lib.seccomp_syscall_resolve_name(name.encode())
        rules = []
        if name in ('read', 'write'):
            rules = [Comparison(0, 4, int(name == 'write'), 0)]
        if name == 'mmap':
            rules = [Comparison(2, 7, 4, 0), Comparison(3, 7, 32, 32)]
        if nr < 0 or lib.seccomp_rule_add_array(ctx, 0x7fff0000, nr, len(rules),
                                               (Comparison * len(rules))(*rules)):
            raise RuntimeError()
    if lib.seccomp_load(ctx):
        raise RuntimeError()

def inspect(data):
    global phase
    if not re.match(rb'%PDF-(?:1\.[0-7]|2\.0)[\r\n]', data):
        os._exit(35)
    if not data.rstrip().endswith(b'%%EOF'):
        os._exit(36)
    # A strict reader can still accept two concatenated PDFs or a second
    # startxref pointing back to an earlier document. Reject extra end markers.
    if data.count(b'%%EOF') != 1:
        os._exit(31)
    phase = 37
    pdf = pypdf.PdfReader(io.BytesIO(data), strict=True)
    if pdf.is_encrypted or '/Prev' in pdf.trailer:
        os._exit(31)
    phase = 38
    if not 1 <= len(pdf.pages) <= 24:
        os._exit(32)
    phase = 39
    forbidden = set('/OpenAction /AA /JS /JavaScript /Launch /EmbeddedFile /EmbeddedFiles /EF /Filespec /RichMedia /XFA /AcroForm /SubmitForm /ImportData /GoToR /GoToE /Sound /Movie /3D /URI /Rendition /FileAttachment /Collection /Encrypt /Action /OCProperties /F /FFilter /FDecodeParms'.split())
    review = len(sys.argv) > 2 and sys.argv[2] == 'review'
    if review:
        forbidden.update('/Annots /XObject /Image /Pattern /Shading /Type3 /ActualText /Alt /OPI /Thumb /Metadata'.split())
    stack = [pdf.trailer]
    seen = set()
    strings = []
    for _ in range(100000):
        if not stack:
            break
        item = stack.pop()
        if isinstance(item, IndirectObject):
            key = (item.idnum, item.generation)
            if key not in seen:
                seen.add(key)
                stack.append(item.get_object())
        elif isinstance(item, dict):
            if forbidden.intersection(item) or ('/S' in item and '/A' in item):
                os._exit(31)
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, str):
            if item in forbidden:
                os._exit(31)
            if not item.startswith('/'):
                strings.append(item)
    else:
        raise ValueError()
    phase = 40
    if review:
        # Restrict independent review to text documents. No inline images,
        # rendered external objects or invisible text rendering modes.
        for page in pdf.pages:
            for operands, op in page.get_contents().operations:
                if op in (b'INLINE IMAGE', b'Do', b'sh') or (op == b'Tr' and operands != [0]):
                    os._exit(31)
    pages = [page.extract_text() for page in pdf.pages]
    if any(not page.strip() for page in pages):
        os._exit(33)
    phase = 41
    text = '\n'.join(pages)
    extra = '\n'.join(strings)
    if len(text) + len(extra) > 160000:
        os._exit(32)
    return json.dumps([text, extra], ensure_ascii=False).encode()

isolate()
# Report the failing stage only. No exception text crosses isolation.
phase = 34
try:
    raw = sys.stdin.buffer.read(5242881)
    if not 0 < len(raw) <= 5242880:
        os._exit(1)
    out = inspect(raw)
    os._exit(0 if os.write(1, out) == len(out) else 1)
except BaseException:
    os._exit(phase)
