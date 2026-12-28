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
from pypdf.generic import (IndirectObject, NameObject, DictionaryObject,
                           NumberObject, FloatObject, NullObject, ArrayObject)

if pypdf.__version__ != '7.4.2':
    raise RuntimeError()
logging.disable(logging.CRITICAL)
# Resolve text codecs, including the predefined CMaps, before disabling file access.
for codec in ('charmap', 'utf-16-be', 'utf-16-le', 'cp1252', 'latin1', 'mac_roman',
              'utf-8', 'ascii', 'gbk', 'gb2312', 'gb18030', 'cp950', 'cp932'):
    codecs.lookup(codec)

review = len(sys.argv) > 2 and sys.argv[2] == 'review'
suffixes = None
if review:
    # Preload the optional system library before isolation. Use only its
    # built-in list. Missing library or data retains conservative rules.
    try:
        psl = c.CDLL('libpsl.so.5')
        psl.psl_builtin.restype = c.c_void_p
        psl.psl_is_public_suffix2.argtypes = [c.c_void_p, c.c_char_p, c.c_int]
        suffixes = psl.psl_builtin()
    except (OSError, AttributeError):
        suffixes = None

def prose_boundaries(value):
    # Removing all whitespace can manufacture a domain across sentences.
    # Only exempt a full stop before ordinary title-case prose when the next
    # word is not a known suffix. Preserve direct and disguised domain vetoes.
    if not suffixes or len(value) > 48000 or not value.isascii():
        return False
    def separate(match):
        word = match.group(1).lower().encode('ascii')
        # PSL_TYPE_ANY | PSL_TYPE_NO_STAR_RULE (libpsl.h).
        if psl.psl_is_public_suffix2(suffixes, word, 7) != 0:
            return match.group(0)
        return '!' + match.group(1)
    scoped = re.sub(r'(?<=[A-Za-z0-9])\. ([A-Z][a-z]{3,30})(?= [a-z]{2,}\b)', separate, value)
    compact = re.sub(r'\s+', '', scoped.lower())
    return not re.search(r'[a-z0-9-]\.[a-z]{2,}\b', compact, flags=re.ASCII)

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

# Only an explicit local page destination can be a passive opening view.
# Reject named destinations, action dictionaries and non-page references.
def local_view(view, page_refs):
    if not isinstance(view, ArrayObject) or not 2 <= len(view) <= 6:
        return False
    page, mode = view[:2]
    if not isinstance(page, IndirectObject) or (page.idnum, page.generation) not in page_refs:
        return False
    counts = {'/Fit': 0, '/FitB': 0, '/FitH': 1, '/FitV': 1, '/FitBH': 1,
              '/FitBV': 1, '/XYZ': 3, '/FitR': 4}
    if not isinstance(mode, NameObject) or counts.get(mode) != len(view) - 2:
        return False
    return all((isinstance(n, NullObject) and mode != '/FitR') or
               (isinstance(n, (NumberObject, FloatObject)) and abs(n) <= 10000000)
               for n in view[2:])

def annotation_flags(item):
    # /F is also an external file reference in other dictionaries and streams.
    # Restrict the exception to ordinary annotations with integer flag bits.
    kind = item.get('/Subtype')
    rect = item.get('/Rect')
    flags = item.get('/F')
    return (type(item) is DictionaryObject and
            ('/Type' not in item or (isinstance(item.get('/Type'), NameObject) and
                                     item.get('/Type') == '/Annot')) and
            isinstance(kind, NameObject) and
            kind in ('/Text', '/Highlight', '/Underline', '/StrikeOut', '/Link', '/Stamp',
                     '/Square', '/Circle', '/Line', '/FreeText', '/Ink', '/Squiggly') and
            isinstance(rect, ArrayObject) and len(rect) == 4 and
            all(isinstance(n, (NumberObject, FloatObject)) for n in rect) and
            isinstance(flags, NumberObject) and 0 <= flags <= 1023 and
            not any(key in item for key in ('/S', '/A', '/AA', '/Next', '/FS', '/EF')))

def layout_attributes(item):
    # In tagged documents /S is a structural role and /A can be a set of
    # layout attributes. Only numeric formatting attributes are passive here.
    role = item.get('/S')
    attrs = item.get('/A')
    if not (type(item) is DictionaryObject and isinstance(item.get('/Type'), NameObject)
            and item.get('/Type') == '/StructElem' and isinstance(role, NameObject)
            and role in ('/P', '/Span', '/Table', '/TR', '/TD', '/TH', '/Document', '/Div', '/Sect')
            and type(attrs) is DictionaryObject and isinstance(attrs.get('/O'), NameObject)
            and attrs.get('/O') in ('/Layout', '/Table')):
        return False
    numeric = {'/SpaceBefore', '/SpaceAfter', '/StartIndent', '/EndIndent', '/TextIndent',
               '/RowSpan', '/ColSpan', '/Width', '/Height'}
    return all(k in numeric and isinstance(v, (NumberObject, FloatObject)) and abs(v) <= 10000000
               for k, v in attrs.items() if k != '/O')

def empty_form(form):
    return (type(form) is DictionaryObject and set(form) == {'/Fields'} and
            isinstance(form.get('/Fields'), ArrayObject) and len(form['/Fields']) == 0)

def inspect(data):
    global phase
    if not re.match(rb'%PDF-(?:1\.[0-7]|2\.0)[\r\n]', data):
        os._exit(35)
    if not data.rstrip().endswith(b'%%EOF'):
        os._exit(36)
    # A strict reader can still accept two concatenated PDFs or a second
    # startxref pointing back to an earlier document. Reject extra end markers.
    if data.count(b'%%EOF') != 1:
        os._exit(42)
    phase = 37
    pdf = pypdf.PdfReader(io.BytesIO(data), strict=True)
    if pdf.is_encrypted:
        os._exit(43)
    if '/Prev' in pdf.trailer:
        os._exit(42)
    phase = 38
    if not 1 <= len(pdf.pages) <= 24:
        os._exit(32)
    phase = 39
    catalog = pdf.trailer['/Root']
    page_refs = {(page.indirect_reference.idnum, page.indirect_reference.generation)
                 for page in pdf.pages if page.indirect_reference is not None}
    forbidden = set('/OpenAction /AA /JS /JavaScript /Launch /EmbeddedFile /EmbeddedFiles /EF /Filespec /RichMedia /XFA /AcroForm /SubmitForm /ImportData /GoToR /GoToE /Sound /Movie /3D /URI /Rendition /FileAttachment /Collection /Encrypt /Action /OCProperties /F /FFilter /FDecodeParms'.split())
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
            blocked = forbidden.intersection(item)
            if not review:
                if '/F' in blocked and annotation_flags(item):
                    blocked.remove('/F')
                if item is catalog:
                    if '/OpenAction' in blocked and local_view(item['/OpenAction'], page_refs):
                        blocked.remove('/OpenAction')
                    if '/AcroForm' in blocked and empty_form(item['/AcroForm']):
                        blocked.remove('/AcroForm')
            if blocked or ('/S' in item and '/A' in item and (review or not layout_attributes(item))):
                if '/URI' in blocked:
                    os._exit(44)
                if blocked.intersection(('/JS', '/JavaScript', '/OpenAction', '/AA', '/Launch', '/Action')):
                    os._exit(45)
                if blocked.intersection(('/EmbeddedFile', '/Filespec', '/EmbeddedFiles', '/EF', '/F', '/FileAttachment')):
                    os._exit(46)
                if blocked.intersection(('/AcroForm', '/XFA', '/SubmitForm', '/ImportData')):
                    os._exit(47)
                os._exit(48 if review else 49)
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, NameObject):
            if item in forbidden:
                os._exit(44 if item == '/URI' else 49)
        elif isinstance(item, str):
            if review and item in forbidden:
                os._exit(48)
            # A literal such as (/URI) is data, never an action name. Include
            # even slash-prefixed literals in exclusion and injection screening.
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
                    os._exit(48)
    pages = [page.extract_text() for page in pdf.pages]
    if not any(text.strip() for text in pages):
        os._exit(33)
    for page, page_text in zip(pdf.pages, pages):
        if page_text.strip():
            continue
        # A truly blank separator page has no drawing or text operations.
        # Scans, vector outlines, annotations and incomplete reads stay held.
        if review or '/Annots' in page:
            os._exit(33)
        contents = page.get_contents()
        if contents is not None and contents.operations:
            os._exit(33)
    phase = 41
    text = '\n'.join(pages)
    extra = '\n'.join(strings)
    if len(text) + len(extra) > 160000:
        os._exit(32)
    output = [text, extra]
    if review:
        output.extend((prose_boundaries(text), prose_boundaries(extra)))
    return json.dumps(output, ensure_ascii=False).encode()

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
