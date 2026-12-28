"""Чтение PE NativeAOT без загрузки модуля. Формат dotnet/runtime, src/coreclr:
nativeaot/Runtime/inc/ModuleHeaders.h, tools/Common/Internal/{Runtime,Metadata/NativeFormat}.
Поддерживаем NativeFormat с RootNamespaceDefinition и 25-битными смещениями.
"""
from dataclasses import dataclass
import re
import struct

import pefile

# ReadyToRunSectionType.ReadonlyBlobRegionStart + ReflectionMapBlob
TYPES, INVOKE, FIXUPS, METADATA, STACK = 301, 306, 308, 313, 327
MAX_SCOPES = 512
MAX_RECORDS = 600_000
MAX_TEXT = 512 * 1024
MAX_BLOB = 48 * 1024 * 1024
FRAMEWORK = re.compile(r"\.NETCoreApp,Version=v(\d{1,2}\.\d{1,2}(?:\.\d{1,3})?)")
BAD_DATA = (ValueError, IndexError, struct.error, OverflowError)


@dataclass(frozen=True)
class Scope:
    name: str
    namespace: int
    version: str

    @property
    def label(self):
        return self.name + (f"  ·  .NET {self.version}" if self.version else "")


@dataclass(frozen=True)
class Image:
    base: int
    blobs: dict
    code: tuple
    version: tuple

    def executable(self, rva):
        return any(start <= rva < end for start, end in self.code)


def _header(pe, start, end):
    data = pe.__data__
    _, major, minor, _, count, width, encoding = struct.unpack_from("<4sHHIHBB", data, start)
    ptr = 8 if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else 4
    if not (1 <= major <= 255 and 3 <= count <= 128 and width == 8 + ptr and encoding == 1):
        return None
    if start + 16 + width * count > end:
        return None
    base = pe.OPTIONAL_HEADER.ImageBase
    seen, blobs = set(), {}
    for i in range(count):
        kind, size, va = struct.unpack_from("<IIQ" if ptr == 8 else "<III", data, start + 16 + width * i)
        if kind in seen:
            return None
        seen.add(kind)
        if kind not in (TYPES, INVOKE, FIXUPS, METADATA, STACK, 204):
            continue
        rva = va - base
        if not size or size > MAX_BLOB:
            continue
        # Виртуальный хвост .bss и пересечение границ секции не являются данными файла.
        for section in pe.sections:
            delta = rva - section.VirtualAddress
            at = section.PointerToRawData + delta
            if (0 <= delta and delta + size <= section.SizeOfRawData and at + size <= len(data)
                    and rva + size <= pe.OPTIONAL_HEADER.SizeOfImage):
                blobs[kind] = (at, size, rva)
                break
    if 204 not in blobs or not {201, 202}.issubset(seen) or not seen.intersection({205, 206, METADATA}):
        return None
    code = tuple((s.VirtualAddress, s.VirtualAddress + s.SizeOfRawData)
                 for s in pe.sections if s.Characteristics & 0x20000000)
    return Image(base, blobs, code, (major, minor))


def identify(pe):
    """Ищем структурный заголовок в данных образа, исключая оверлей и строки ресурсов."""
    data = pe.__data__
    left, candidates = 256 << 20, 128
    for s in pe.sections[:96]:
        if not s.Characteristics & 0x40 or s.Name.rstrip(b"\0") in (b".rsrc", b".reloc", b".pdata"):
            continue
        pos = s.PointerToRawData
        end = min(len(data), pos + min(left, s.SizeOfRawData))
        left -= max(0, end - pos)
        while pos + 16 <= end and candidates:
            pos = data.find(b"RTR\0", pos, end)
            if pos < 0:
                break
            candidates -= 1
            if pos % 4 == 0 and pos + 16 <= end:
                image = _header(pe, pos, end)
                if image:
                    return image
            pos += 4
    return None


class Reader:
    """Смещения внутри одного блока. Ни каталоги, ни строки не читаются до конца EXE."""
    def __init__(self, data, blob):
        self.data = data
        self.start, self.size, self.rva = blob

    def at(self, pos, length=1):
        if pos < 0 or pos + length > self.size:
            raise ValueError("Смещение вне блока NativeAOT")
        return self.start + pos

    def u32(self, pos, signed=False):
        return struct.unpack_from("<i" if signed else "<I", self.data, self.at(pos, 4))[0]

    def uint(self, pos):
        # NativePrimitiveDecoder.DecodeUnsigned: число единиц справа задаёт длину.
        first = self.data[self.at(pos)]
        if not first & 1:
            return first >> 1, pos + 1
        if first == 15:
            return self.u32(pos + 1), pos + 5
        width = 2 if not first & 2 else 3 if not first & 4 else 4 if not first & 8 else 0
        if not width:
            raise ValueError("Некорректное число NativeFormat")
        start = self.at(pos, width)
        return int.from_bytes(self.data[start:start + width], "little") >> width, pos + width

    def skip(self, pos, count):
        for _ in range(count):
            _, pos = self.uint(pos)
        return pos

    def string(self, pos):
        if not pos:
            return ""
        size, pos = self.uint(pos)
        if not 0 < size <= 1024:
            return ""
        start = self.at(pos, size)
        value = self.data[start:start + size].decode("utf-8")
        if not value.isprintable():
            return ""
        return value

    def array(self, pos, limit):
        n, pos = self.uint(pos)
        if n > limit:
            raise ValueError("Слишком много записей NativeFormat")
        result = []
        for _ in range(n):
            item, pos = self.uint(pos)
            result.append(item)
        return result, pos


class Metadata(Reader):
    def namespace(self, pos):
        names = []
        for _ in range(32):
            parent, cur = self.uint(pos)
            part = self.string(self.uint(cur)[0])
            if part:
                names.append(part)
            if parent & 127 == 0x38:  # ScopeDefinition
                return ".".join(reversed(names))
            if parent & 127 != 0x2F:  # NamespaceDefinition
                break
            pos = parent >> 7
        raise ValueError("Некорректное пространство имён")

    def type_name(self, pos, depth=0):
        if depth >= 16:
            raise ValueError("Глубокая вложенность типов")
        namespace, cur = self.uint(self.skip(pos, 2))
        name, cur = self.uint(cur)
        outer, _ = self.uint(self.skip(cur, 2))
        prefix = self.type_name(outer, depth + 1) if outer else self.namespace(namespace)
        simple = self.string(name)
        if not simple or len(prefix) + len(simple) > 1024:
            raise ValueError("Нет имени типа")
        return prefix + ("+" if outer else ".") + simple if prefix else simple

    def method(self, pos):
        return self.string(self.uint(self.skip(pos, 2))[0])

    def owner(self, kind, pos):
        if kind == 0x3A:
            return self.type_name(pos)
        if kind != 0x3D:  # TypeReference в таблице трассировки
            return ""
        names = []
        for _ in range(32):
            parent, cur = self.uint(pos)
            part = self.string(self.uint(cur)[0])
            if part:
                names.append(part)
            kind, pos = parent & 127, parent >> 7
            if kind == 0x39:  # ScopeReference
                return ".".join(reversed(names))
            if kind not in (0x30, 0x3D):
                break
        return ""

    def framework(self, attrs):
        for pos in attrs:
            ctor, cur = self.uint(pos)
            if ctor & 127 not in (0x36, 0x27):  # QualifiedMethod / MemberReference
                continue
            count, cur = self.uint(cur)
            if count != 1:
                continue
            arg, _ = self.uint(cur)
            if arg & 127 != 0x1A:  # ConstantStringValue
                continue
            version = FRAMEWORK.fullmatch(self.string(arg >> 7))
            if version:
                first, cur = self.uint(ctor >> 7)
                second, _ = self.uint(cur)
                if ctor & 127 == 0x36:
                    name, owner = self.method(first), self.type_name(second)
                else:
                    name, owner = self.string(second), self.owner(first & 127, first >> 7)
                if name == ".ctor" and owner == "System.Runtime.Versioning.TargetFrameworkAttribute":
                    return version[1]
        return ""

    def scope(self, pos, remaining):
        _, cur = self.uint(pos)
        name, cur = self.uint(cur)
        cur = self.skip(cur, 5)  # алгоритм хэша и четыре компонента версии сборки
        length, cur = self.uint(cur)
        _, cur = self.uint(cur + length)  # открытый ключ и культура
        root, cur = self.uint(cur)
        if self.uint(root)[0] != (pos << 7 | 0x38):
            raise ValueError("Другая схема NativeFormat")
        attrs, _ = self.array(self.skip(cur, 2), min(remaining, 4096))
        return Scope(self.string(name), root, self.framework(attrs)), len(attrs)

    def scopes(self):
        if self.u32(0) != 0xDEADDFFD:
            raise ValueError("Нет заголовка NativeFormat")
        offsets, _ = self.array(4, MAX_SCOPES)
        result = {}
        remaining = 32768
        for offset in dict.fromkeys(offsets):
            try:
                scope, used = self.scope(offset, remaining)
                remaining -= used
                if scope.name:
                    result[offset] = scope
            except BAD_DATA:
                continue
        return result

    def types(self, root):
        pending = [(root, False)]
        seen = set()
        remaining = 100_000
        while pending:
            pos, is_type = pending.pop()
            if (pos, is_type) in seen:
                continue
            seen.add((pos, is_type))
            if not is_type:
                types, cur = self.array(self.skip(pos, 2), remaining)
                forwards, cur = self.array(cur, remaining)
                spaces, _ = self.array(cur, remaining)
                pending.extend((p, False) for p in reversed(spaces))
                pending.extend((p, True) for p in reversed(types))
                remaining -= len(spaces) + len(types) + len(forwards) + 1
            else:
                nested, cur = self.array(self.skip(pos, 7), remaining)
                methods, _ = self.array(cur, remaining)
                pending.extend((p, True) for p in reversed(nested))
                remaining -= len(nested) + len(methods) + 1
                yield pos, methods

    def listing(self, scope):
        lines = [scope.name, "Целевая версия .NET: " + (scope.version or "не указана"), ""]
        length = 0
        try:
            for pos, methods in self.types(scope.namespace):
                name = self.type_name(pos)
                lines.append(name)
                length += len(name)
                for method in methods:
                    value = self.method(method)
                    if value:
                        lines.append("    " + value)
                        length += len(value) + 5
                    if length >= MAX_TEXT or len(lines) >= 15000:
                        break
                if length >= MAX_TEXT or len(lines) >= 15000:
                    lines.append("… Достигнут предел предварительного просмотра.")
                    break
        except BAD_DATA:
            lines.append("Часть записей недоступна или превышен лимит разбора.")
        return "\n".join(lines)


def _entries(table, check):
    # NativeHashtable: после индекса бакетов пары hash-low и относительного смещения.
    data = table.data
    header = data[table.at(0)]
    width = 1 << (header & 3)
    buckets = 1 << (header >> 2)
    if buckets > 1 << 20 or width > 4:
        raise ValueError("Повреждён индекс NativeHashtable")
    first = table.at(1, (buckets + 1) * width)
    last = first + buckets * width
    pos = 1 + int.from_bytes(data[first:first + width], "little")
    end = 1 + int.from_bytes(data[last:last + width], "little")
    if pos != 1 + width * (buckets + 1) or not pos <= end <= table.size:
        raise ValueError("Неверные границы NativeHashtable")
    count = 0
    while pos < end:
        if count % 4096 == 0:
            check()
        count += 1
        if count > MAX_RECORDS:
            raise ValueError("Слишком много записей NativeHashtable")
        offset, after = table.uint(pos + 1)
        record = pos + 1 + offset
        if after > end or not end <= record < table.size:
            raise ValueError("Неверный адрес записи NativeHashtable")
        yield record
        pos = after


def _invocations(image, md, targets, check):
    """ReflectionInvokeMap. Ключ метода может повторяться в разных классах."""
    table, refs, types = (Reader(md.data, image.blobs[k]) for k in (INVOKE, FIXUPS, TYPES))
    matched = {}
    owners = {}
    for pos in _entries(table, check):
        flags, pos = table.uint(pos)
        if not flags & 0x20:  # InvokeTableFlags.HasEntrypoint для этой схемы
            continue
        method, pos = table.uint(pos)
        owner, pos = table.uint(pos)
        entry, _ = table.uint(pos)
        ptr = entry * 4
        rva = refs.rva + ptr + refs.u32(ptr, signed=True)
        if rva in targets:
            key = (method, owner)
            matched[rva] = key if matched.get(rva, key) == key else None
            if len(owners) < 40000:
                owners[owner] = 0
    if not matched:
        return
    for pos in _entries(types, check):
        index, pos = types.uint(pos)
        if index in owners:
            token, _ = types.uint(pos)
            owners[index] = token if owners[index] in (0, token) else -1
    for rva, key in matched.items():
        if key is None:
            continue
        method, owner = key
        token = owners.get(owner, 0)
        if token >> 25 == 0x3A:  # TypeDefinition
            yield rva, md.type_name(token & 0x1FFFFFF), md.method(method)


def _stack_names(image, md, targets, check):
    table = Reader(md.data, image.blobs[STACK])
    count = table.u32(0)
    if count > MAX_RECORDS or count * 5 + 4 > table.size:
        raise ValueError("Неверное число записей стека")
    pos, token, name = 4, 0, 0
    for i in range(count):
        if i % 4096 == 0:
            check()
        command = table.data[table.at(pos)]
        pos += 1
        if command & ~31:
            raise ValueError("Неизвестный формат записи стека")
        if command & 1:
            token, pos = table.u32(pos), pos + 4
        if command & 2:
            name, pos = table.uint(pos)
        pos = table.skip(pos, bool(command & 4) + 2 * bool(command & 8))
        rva = table.rva + pos + table.u32(pos, signed=True)
        pos += 4
        if rva in targets and not command & 16:
            yield rva, md.owner(token >> 25, token & 0x1FFFFFF), md.string(name)
    if pos != table.size:
        raise ValueError("Несовпадение размера таблицы стека")


def resolve(image, md, addresses, check):
    targets = {a - image.base for a in addresses if image.executable(a - image.base)}
    if not targets:
        return {}
    result = {}
    for required, read in (((STACK,), _stack_names), ((INVOKE, FIXUPS, TYPES), _invocations)):
        if not all(k in image.blobs for k in required):
            continue
        names = {}
        try:
            for rva, owner, method in read(image, md, targets, check):
                if owner and method:
                    name = owner + ("" if method.startswith(".") else ".") + method
                    names[rva] = name if names.get(rva, name) == name else None
        except BAD_DATA:
            continue  # не использовать частично прочитанную таблицу
        for rva, name in names.items():
            va = image.base + rva
            result[va] = name if result.get(va, name) == name else None
    return {va: name for va, name in result.items() if name}


def frameworks(scopes):
    versions = {s.version for s in scopes.values() if s.version}
    return ", ".join(sorted(versions, key=lambda value: tuple(map(int, value.split("."))), reverse=True))


def inspect(pe):
    directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    if len(directories) > 14 and directories[14].VirtualAddress and directories[14].Size:
        return None, {}
    image = identify(pe)
    if not image:
        return None, {}
    if METADATA in image.blobs:
        try:
            return image, Metadata(pe.__data__, image.blobs[METADATA]).scopes()
        except BAD_DATA:
            pass
    return image, {}


def catalog(path, offset, expected):
    with pefile.PE(str(path), fast_load=True) as pe:
        image, scopes = inspect(pe)
        scope = scopes.get(offset)
        if scope is None or scope.label != expected:
            raise ValueError("Метаданные изменились. Откройте файл заново.")
        return Metadata(pe.__data__, image.blobs[METADATA]).listing(scope)


def function_names(node, funcs, check=lambda: None):
    if not any(child.kind == "nativeaot" for child in node.children):
        return {}
    try:
        with pefile.PE(str(node.path), fast_load=True) as pe:
            image, scopes = inspect(pe)
            if scopes:
                md = Metadata(pe.__data__, image.blobs[METADATA])
                return resolve(image, md, (f["addr"] for f in funcs), check)
    except (OSError, pefile.PEFormatError, *BAD_DATA):
        return {}
    return {}
