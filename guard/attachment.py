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
                           NumberObject, FloatObject, NullObject, ArrayObject,
                           BooleanObject, TextStringObject, StreamObject, read_object)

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
            not any(key in item for key in ('/S', '/AA', '/Next', '/FS', '/EF')))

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
    # No interactive fields, signatures, generated appearances or scripts.
    if (type(form) is not DictionaryObject or '/Fields' not in form or
            set(form) - {'/Fields', '/CO', '/NeedAppearances', '/SigFlags', '/DA', '/DR'}):
        return False
    for key in ('/Fields', '/CO'):
        if key in form and (type(form[key]) is not ArrayObject or len(form[key])):
            return False
    if '/NeedAppearances' in form and (type(form['/NeedAppearances']) is not BooleanObject
                                       or form['/NeedAppearances'].value is not False):
        return False
    if '/SigFlags' in form and (type(form['/SigFlags']) is not NumberObject or form['/SigFlags'] != 0):
        return False
    if '/DA' in form and (type(form['/DA']) is not TextStringObject or not re.fullmatch(
            r' */[A-Za-z0-9_-]{1,48} +[0-9]{1,3} +Tf(?: +0 +g)? *', form['/DA'])):
        return False
    if '/DR' in form:
        defaults = form['/DR']
        if type(defaults) is not DictionaryObject or set(defaults) - {'/Font'}:
            return False
        if '/Font' in defaults:
            fonts = defaults['/Font']
            if type(fonts) is not DictionaryObject or len(fonts) > 32:
                return False
            for key in fonts:
                font = fonts[key]
                if (type(font) is not DictionaryObject or type(font.get('/Type')) is not NameObject
                        or font['/Type'] != '/Font'):
                    return False
    return True


def classic_linearization(data, pdf):
    # A web-optimized single document has a forward /Prev, an early dummy
    # startxref and disjoint object ranges. Verify the complete physical layout
    # against the strict reader. Do not treat an arbitrary /Linearized flag as proof.
    first = pdf._startxref
    main = pdf.trailer.get('/Prev')
    size = pdf.trailer.get('/Size')
    if not (type(main) is NumberObject and type(size) is NumberObject and
            0 < first < main < len(data) and 3 <= size <= 10000 and
            not pdf.xref_objStm and set(pdf.xref) == {0, 65535} and not pdf.xref[65535] and
            data.count(b'%PDF-') == 1 and data.count(b'startxref') == 2):
        return False
    offsets = pdf.xref[0]
    if set(offsets) != set(range(1, size)) or len(set(offsets.values())) != size - 1:
        return False
    ids = sorted(offsets, key=offsets.get)
    split = ids[0]
    if not (1 < split < size and ids == list(range(split, size)) + list(range(1, split)) and
            offsets[split] < first < offsets[ids[1]] and
            offsets[ids[-1]] < main and re.fullmatch(
                rb'%PDF-[0-9]\.[0-9]\r?\n(?:%[^\r\n]*\r?\n)?', data[:offsets[split]])):
        return False
    info = pdf.get_object(split)
    if (type(info) is not DictionaryObject or
            set(info) != {'/Linearized', '/L', '/H', '/O', '/E', '/N', '/T'} or
            any(type(info.get(k)) is not NumberObject for k in info if k != '/H') or
            info['/Linearized'] != 1 or info['/L'] != len(data) or
            info['/N'] != len(pdf.pages) or info['/O'] != pdf.pages[0].indirect_reference.idnum or
            info['/E'] != offsets[1] or not first < info['/E'] < main):
        return False
    hints = info.get('/H')
    if (type(hints) is not ArrayObject or len(hints) != 2 or
            not all(type(n) is NumberObject and n > 0 for n in hints) or
            info['/O'] <= split or hints[0] != offsets[info['/O'] - 1] or
            hints[0] + hints[1] != offsets[info['/O']]):
        return False
    stream = io.BytesIO(data)
    for start, end, lo, hi, pointer in ((first, offsets[ids[1]], split, size, 0),
                                         (main, len(data), 0, split, first)):
        stream.seek(start)
        if stream.readline().strip() != b'xref' or stream.readline().split() != [
                str(lo).encode(), str(hi - lo).encode()]:
            return False
        if not lo and info['/T'] != stream.tell() - 1:
            return False
        for oid in range(lo, hi):
            entry = b'0000000000 65535 f' if not oid else b'%010d 00000 n' % offsets[oid]
            if stream.readline().rstrip() != entry:
                return False
        prefix = re.compile(rb'trailer\s+').match(data, stream.tell())
        if not prefix:
            return False
        stream.seek(prefix.end())
        trailer = read_object(stream, pdf)
        keys = {'/Size', '/ID', '/Root', '/Info', '/Prev'} if lo else {'/Size', '/ID'}
        if (type(trailer) is not DictionaryObject or set(trailer) - keys or
                type(trailer.get('/Size')) is not NumberObject or
                trailer.get('/Size') != hi or (lo and (trailer.get('/Prev') != main or
                trailer.get('/Root') != pdf.trailer.get('/Root'))) or
                not re.fullmatch(rb'\s+startxref\s+' + str(pointer).encode() + rb'\s+%%EOF\s*',
                                 data[stream.tell():end])):
            return False
        if '/ID' in trailer and (type(trailer.get('/ID')) is not ArrayObject or
                                len(trailer['/ID']) != 2 or any(not isinstance(v, (str, bytes))
                                or isinstance(v, NameObject) for v in trailer['/ID'])):
            return False
    # Reject gaps containing extra objects, shadow versions or trailing data.
    for i, oid in enumerate(ids):
        end = first if not i else offsets[ids[i + 1]] if i + 1 < len(ids) else main
        stream.seek(offsets[oid])
        if stream.readline().split() != [str(oid).encode(), b'0', b'obj']:
            return False
        obj = read_object(stream, pdf)
        if (not re.fullmatch(rb'\s+endobj\s+', data[stream.tell():end]) or
                (isinstance(obj, dict) and obj.get('/Type') in ('/ObjStm', '/XRef')) or
                (offsets[oid] == hints[0] and not isinstance(obj, StreamObject))):
            return False
    return True


def inspect(data):
    global phase
    if not re.match(rb'%PDF-(?:1\.[0-7]|2\.0)[\r\n]', data):
        os._exit(35)
    if not data.rstrip().endswith(b'%%EOF'):
        os._exit(36)
    # A strict reader can still accept two concatenated PDFs or a second
    # startxref pointing back to an earlier document. Only try the narrow
    # two-table exception for ordinary mail, then verify every section below.
    multiple = data.count(b'%%EOF') != 1
    if multiple and (review or data.count(b'%%EOF') != 2 or
                     not re.search(rb'/Linearized\b', data[:1024])):
        os._exit(42)
    phase = 37
    pdf = pypdf.PdfReader(io.BytesIO(data), strict=True)
    if pdf.is_encrypted:
        os._exit(43)
    if not multiple and '/Prev' in pdf.trailer:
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
    if multiple:
        if not classic_linearization(data, pdf):
            os._exit(50)
        # Also inspect every indirect object, even if unreachable from /Root.
        stack.extend(IndirectObject(oid, 0, pdf) for oid in pdf.xref[0])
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
                    if '/A' not in item:
                        blocked.remove('/F')
                    elif item['/Subtype'] == '/Link' and '/Dest' not in item and '/PA' not in item:
                        action = item['/A']
                        if type(action) is DictionaryObject and type(action.get('/S')) is NameObject:
                            if action['/S'] == '/URI':
                                os._exit(51)
                            if (set(action) == {'/S', '/D'} and action['/S'] == '/GoTo'
                                    and local_view(action['/D'], page_refs)):
                                blocked.remove('/F')
                    if '/F' in blocked:
                        os._exit(45)
                if item is catalog:
                    if '/URI' in blocked and type(item['/URI']) is DictionaryObject and not item['/URI']:
                        blocked.remove('/URI')
                    if '/OpenAction' in blocked and local_view(item['/OpenAction'], page_refs):
                        blocked.remove('/OpenAction')
                    if '/AcroForm' in blocked and empty_form(item['/AcroForm']):
                        blocked.remove('/AcroForm')
            if blocked or ('/S' in item and '/A' in item and (review or not layout_attributes(item))):
                if '/URI' in blocked:
                    if item.get('/S') == '/URI':
                        os._exit(51)
                    os._exit(44)
                if blocked.intersection(('/EmbeddedFile', '/EmbeddedFiles', '/EF', '/FileAttachment')):
                    os._exit(52)
                if '/AcroForm' in blocked and item is catalog:
                    form = item['/AcroForm']
                    if type(form) is DictionaryObject and '/Fields' in form and isinstance(
                            form['/Fields'], ArrayObject) and form['/Fields']:
                        os._exit(53)
                if blocked.intersection(('/JS', '/JavaScript', '/OpenAction', '/AA', '/Launch', '/Action')):
                    os._exit(45)
                if blocked.intersection(('/Filespec', '/F')):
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
