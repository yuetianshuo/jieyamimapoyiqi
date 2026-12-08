#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""压缩包密码恢复工具（字典 + 暴力枚举）

支持格式:
    * ZIP (ZipCrypto)     内置引擎，多进程高速测试
    * ZIP (WinZip AES)    安装 pyzipper 后高速测试，否则调用 7-Zip
    * 7z / RAR            调用 7-Zip (7z.exe)

用法示例:
    python archive_password_finder.py 压缩包.zip
    python archive_password_finder.py 压缩包.zip -w 密码字典.txt
    python archive_password_finder.py 压缩包.zip --brute digits --min 4 --max 6
    python archive_password_finder.py 压缩包.rar -w 密码字典.txt --sevenzip "C:/Program Files/7-Zip/7z.exe"

说明:
    * 默认先尝试内置常用密码和压缩包文件名变体，再尝试自定义字典、暴力枚举。
    * 本工具只应在自己合法拥有的压缩包上使用。
"""

from __future__ import annotations

import argparse
import codecs
import itertools
import multiprocessing as mp
import os
import re
import shutil
import string
import struct
import subprocess
import sys
import time
import zipfile
import zlib
from pathlib import Path

try:
    import pyzipper
except ImportError:
    pyzipper = None

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

ZIPFILE_SUPPORTED = {
    zipfile.ZIP_STORED,
    zipfile.ZIP_DEFLATED,
    zipfile.ZIP_BZIP2,
    zipfile.ZIP_LZMA,
}

ZIP_AES_METHOD = 99
ZIP_STRONG_ENCRYPTION = 0x40

# ZipCrypto 使用的逐字节 CRC 表（与 zlib.crc32 的调用方式不同）
def _gen_crc_table():
    table = []
    for value in range(256):
        c = value
        for _ in range(8):
            c = (c >> 1) ^ 0xEDB88320 if c & 1 else c >> 1
        table.append(c)
    return table


_CRC_TABLE = _gen_crc_table()


def _crc32_byte(ch, crc):
    return (crc >> 8) ^ _CRC_TABLE[(crc ^ ch) & 0xFF]


def _zipcrypto_header_check(password, encrypted_header, check_byte):
    """快速校验 ZipCrypto 的 12 字节加密头，避免每个候选都走 zipfile。"""
    key0, key1, key2 = 0x12345678, 0x23456789, 0x34567890
    for c in password:
        key0 = _crc32_byte(c, key0)
        key1 = ((key1 + (key0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        key2 = _crc32_byte(key1 >> 24, key2)

    plain = 0
    for c in encrypted_header:
        temp = (key2 | 2) & 0xFFFF
        plain = c ^ (((temp * (temp ^ 1)) >> 8) & 0xFF)
        key0 = _crc32_byte(plain, key0)
        key1 = ((key1 + (key0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        key2 = _crc32_byte(key1 >> 24, key2)
    return plain == check_byte


def _zipcrypto_decrypt(password, encrypted_header, ciphertext):
    """用 ZipCrypto 解密，返回 12 字节头之后的明文。"""
    key0, key1, key2 = 0x12345678, 0x23456789, 0x34567890
    for c in password:
        key0 = _crc32_byte(c, key0)
        key1 = ((key1 + (key0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        key2 = _crc32_byte(key1 >> 24, key2)

    plaintext = bytearray()
    for c in encrypted_header + ciphertext:
        temp = (key2 | 2) & 0xFFFF
        plain = c ^ (((temp * (temp ^ 1)) >> 8) & 0xFF)
        plaintext.append(plain)
        key0 = _crc32_byte(plain, key0)
        key1 = ((key1 + (key0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        key2 = _crc32_byte(key1 >> 24, key2)
    return bytes(plaintext[12:])


def _deflate_prefix_ok(password, encrypted_header, cipher_prefix):
    """头校验通过后，用 deflate 前缀再排除绝大部分误报。"""
    plain = _zipcrypto_decrypt(password, encrypted_header, cipher_prefix)
    try:
        zlib.decompressobj(-15).decompress(plain)
    except zlib.error:
        return False
    return True

CHARSETS = {
    "digits": string.digits,
    "lower": string.ascii_lowercase,
    "upper": string.ascii_uppercase,
    "alnum": string.ascii_lowercase + string.digits,
    "all": string.ascii_letters + string.digits,
}

_SEVENZIP_HINTS = [
    r"C:\Program Files\7-Zip\7z.exe",
    r"C:\Program Files (x86)\7-Zip\7z.exe",
    os.path.expandvars(r"%LOCALAPPDATA%\Programs\7-Zip\7z.exe"),
]

# 内置常用密码（空格分隔）
_COMMON_WORDS = tuple("""
123456 123456789 12345678 1234567890 1234567 12345 1234 123 12 1 0
111111 11111111 000000 00000000 888888 88888888 666666 66666666 999999 99999999
222222 333333 444444 555555 777777 123123 123123123 112233 121212 131313 141414
151515 161616 171717 181818 191919 202020 654321 543210 987654321 123321 1234321
111222 147258 159357 246810 135790 123abc 123qwe 123qweasd qwe123 qweasd qweasdzxc
a123456 a123456789 abc123 abc123456 abcd1234 abcd123456 qwerty qwerty123 qwertyuiop
qazwsx qazwsx123 1qaz2wsx 1qazxsw2 1q2w3e4r 1q2w3e4r5t 1qaz2wsx3edc q1w2e3r4
q1w2e3r4t5 asdfgh asdfghjkl zxcvbn zxcvbnm zxcvbnm123 password password1 password12
password123 password1234 passw0rd p@ssw0rd p@ssword 123456a a1234567 admin admin1
admin123 admin888 administrator root root123 root1234 superadmin sysadmin test test1
test123 testing temp temp123 guest guest123 user user123 user1234 default changeme
iloveyou iloveyou1 love love123 lovelove forever 520 521 1314 5201314 1314520 1314521
520520 5211314 201314 251314 7758521 7758258 584520 woaini woaini1314 woaini520
woaini123 woaini521 wangba wangzhe wangzherongyao wodemima mimashi mima mima123
mimamima xiaoming xiaohong xiaogang xiaowei xiaoli xiaozhang zhangsan lisi wangwu
zhaoliu welcome welcome1 welcome123 welcome1234 hello hello123 hi123456 monkey dragon
master sunshine princess football baseball superman trustno1 letmein letmein123
qaz123 wsx123 edc123 qweasd123 asdzxc aa123456 aa123456789 aaa123456 abcdef abcdef123
abc123abc q1w2e3 q1w2e3r4t5y6 123456789a 987654321a a987654321 8888888888 6666666666
asdasd asdasd123 asdfasdf asdf1234 qq123456 qq123456789 qq5201314 weixin wechat
weixin123 taobao taobao123 baidu baidu123 alipay 360 360360 2345 52pojie 52pj 3dm
3dmgame ali213 yxdown gamersky pcbeta winrar winrar123 7zip 7z123 bandizip jiesuo
jieya jieyami jiesuomima mima888 mima123456 2024 2025 2026 2023 2022 2021 2020 2019
2018 2017 2016 123456! 123456. 123456789. qwerty! password! 解压密码 密码 我爱你
生日快乐 管理员
""".split())


# ---------------------------------------------------------------------------
# 密码候选来源
# ---------------------------------------------------------------------------

def _year_passwords():
    for year in range(1980, 2027):
        y = str(year)
        yield y
        yield y + y
        yield y + "123"
        yield "123" + y
        yield y + "1234"


def builtin_passwords(archive_path):
    """内置常用密码 + 压缩包文件名变体。"""
    stem = Path(archive_path).stem
    bases = set()
    for base in {stem, stem.strip()}:
        if not base:
            continue
        variants = {
            base,
            base.lower(),
            base.upper(),
            base.capitalize(),
            re.sub(r"[\s_\-]+", "", base),
        }
        bases.update(v for v in variants if v)

    extras = set()
    for base in bases:
        extras.add(base)
        for suffix in ("123", "1234", "12345", "123456", "2024", "2025", "2026", "520", "!"):
            extras.add(base + suffix)

    seen = set()
    for pwd in itertools.chain(sorted(extras), _COMMON_WORDS, _year_passwords()):
        if pwd and pwd not in seen:
            seen.add(pwd)
            yield pwd


def _guess_wordlist_encoding(path):
    with open(path, "rb") as f:
        sample = f.read(65536)
    if sample.startswith(codecs.BOM_UTF8):
        return "utf-8-sig"
    for encoding in ("utf-8", "gb18030"):
        try:
            sample.decode(encoding)
            return encoding
        except UnicodeDecodeError:
            continue
    return "latin-1"


def iter_wordlist(path, encoding="auto"):
    enc = _guess_wordlist_encoding(path) if encoding == "auto" else encoding
    if enc == "utf-8":
        enc = "utf-8-sig"
    with open(path, "r", encoding=enc, errors="replace") as f:
        for line in f:
            pwd = line.rstrip("\r\n")
            if pwd:
                yield pwd


def count_lines(path):
    total = 0
    with open(path, "rb") as f:
        for _ in f:
            total += 1
    return total


def brute_passwords(charset, min_len, max_len):
    for length in range(min_len, max_len + 1):
        for combo in itertools.product(charset, repeat=length):
            yield "".join(combo)


def brute_count(charset, min_len, max_len):
    return sum(len(charset) ** n for n in range(min_len, max_len + 1))


def chunked(iterable, size):
    buf = []
    for item in iterable:
        buf.append(item)
        if len(buf) >= size:
            yield buf
            buf = []
    if buf:
        yield buf


# ---------------------------------------------------------------------------
# ZIP / AES / 7-Zip 后端
# ---------------------------------------------------------------------------

_worker_ctx = {}


def _password_variants(password, mode):
    """把候选密码编码为字节，auto 模式同时尝试 UTF-8 与 GB18030。"""
    if mode != "auto":
        try:
            return ((password.encode(mode), mode),)
        except UnicodeEncodeError:
            return ()
    try:
        password.encode("ascii")
        return ((password.encode("ascii"), "ascii"),)
    except UnicodeEncodeError:
        pass
    variants = []
    for encoding in ("utf-8", "gb18030"):
        try:
            variants.append((password.encode(encoding), encoding))
        except UnicodeEncodeError:
            pass
    return tuple(variants)


def _bump(counter, amount=1):
    with counter.get_lock():
        counter.value += amount


def _zip_init(path, member, counter, pwd_encoding):
    zf = zipfile.ZipFile(path)
    info = zf.getinfo(member)

    encrypted_header = None
    check_byte = None
    cipher_prefix = None
    try:
        zf.fp.seek(info.header_offset)
        local_header = zf.fp.read(30)
        fields = struct.unpack("<IHHHHHIIIHH", local_header)
        filename_len, extra_len = fields[-2], fields[-1]
        zf.fp.seek(info.header_offset + 30 + filename_len + extra_len)
        header = zf.fp.read(12)
        if len(header) == 12:
            encrypted_header = header
            if info.flag_bits & 0x8:
                raw_time = getattr(info, "_raw_time", None)
                if raw_time is None:
                    hour, minute, second = info.date_time[3:6]
                    raw_time = (hour << 11) | (minute << 5) | (second // 2)
                check_byte = (raw_time >> 8) & 0xFF
            else:
                check_byte = (info.CRC >> 24) & 0xFF
            if info.compress_type == zipfile.ZIP_DEFLATED and info.compress_size > 12:
                prefix_size = min(4096, info.compress_size - 12)
                cipher_prefix = zf.fp.read(prefix_size)
    except (OSError, struct.error):
        encrypted_header = None

    _worker_ctx["zf"] = zf
    _worker_ctx["member"] = member
    _worker_ctx["counter"] = counter
    _worker_ctx["pwd_encoding"] = pwd_encoding
    _worker_ctx["enc_header"] = encrypted_header
    _worker_ctx["check_byte"] = check_byte
    _worker_ctx["cipher_prefix"] = cipher_prefix


def _zip_worker(chunk):
    zf = _worker_ctx["zf"]
    member = _worker_ctx["member"]
    counter = _worker_ctx["counter"]
    encoding = _worker_ctx["pwd_encoding"]
    enc_header = _worker_ctx["enc_header"]
    check_byte = _worker_ctx["check_byte"]
    cipher_prefix = _worker_ctx["cipher_prefix"]
    attempts = 0
    for candidate in chunk:
        for pwd, enc_name in _password_variants(candidate, encoding):
            # 先用 12 字节加密头快速筛选，命中后再完整读取校验 CRC
            if enc_header is not None and not _zipcrypto_header_check(pwd, enc_header, check_byte):
                continue
            if cipher_prefix and not _deflate_prefix_ok(pwd, enc_header, cipher_prefix):
                continue
            try:
                with zf.open(member, pwd=pwd) as f:
                    while f.read(1 << 20):
                        pass
                return candidate, enc_name
            except Exception:
                # 任意解密/解压异常都说明该密码不正确，继续尝试下一个
                continue
        attempts += 1
    _bump(counter, attempts)
    return None


def _aes_init(path, member, counter, pwd_encoding):
    _worker_ctx["zf"] = pyzipper.AESZipFile(path)
    _worker_ctx["member"] = member
    _worker_ctx["counter"] = counter
    _worker_ctx["pwd_encoding"] = pwd_encoding


def _aes_worker(chunk):
    zf = _worker_ctx["zf"]
    member = _worker_ctx["member"]
    counter = _worker_ctx["counter"]
    encoding = _worker_ctx["pwd_encoding"]
    attempts = 0
    for candidate in chunk:
        for pwd, enc_name in _password_variants(candidate, encoding):
            try:
                with zf.open(member, pwd=pwd) as f:
                    while f.read(1 << 20):
                        pass
                return candidate, enc_name
            except Exception:
                # 任意解密/解压异常都说明该密码不正确，继续尝试下一个
                continue
        attempts += 1
    _bump(counter, attempts)
    return None


def _seven_init(seven, archive, counter):
    _worker_ctx["seven"] = seven
    _worker_ctx["archive"] = archive
    _worker_ctx["counter"] = counter


def _seven_worker(chunk):
    seven = _worker_ctx["seven"]
    archive = _worker_ctx["archive"]
    counter = _worker_ctx["counter"]
    attempts = 0
    for candidate in chunk:
        try:
            result = subprocess.run(
                [seven, "t", "-y", "-bd", "-p" + candidate, "--", archive],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
            )
            if result.returncode == 0:
                return candidate
        except OSError:
            pass
        attempts += 1
    _bump(counter, attempts)
    return None


def probe_zip(path):
    """探测 ZIP：返回 (kind, member)。

    kind: zip（内置 ZipCrypto）、aes（AES ZIP）、7z（交给 7-Zip）、
          none（无加密条目）、bad（不是可解析的 ZIP）
    """
    try:
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()
    except (zipfile.BadZipFile, OSError):
        return "bad", None

    encrypted = [i for i in infos if (i.flag_bits & 0x1) and not i.is_dir()]
    if not encrypted:
        return "none", None

    native = [
        i for i in encrypted
        if i.compress_type in ZIPFILE_SUPPORTED
        and i.file_size > 0
        and not (i.flag_bits & ZIP_STRONG_ENCRYPTION)
    ]
    if native:
        return "zip", min(native, key=lambda i: i.file_size).filename

    aes = [i for i in encrypted if i.compress_type == ZIP_AES_METHOD and i.file_size > 0]
    if aes:
        return "aes", min(aes, key=lambda i: i.file_size).filename

    return "7z", None


def find_7z(explicit=None):
    if explicit:
        path = shutil.which(explicit) or explicit
        return path if path and os.path.isfile(path) else None
    for name in ("7z", "7zz"):
        path = shutil.which(name)
        if path:
            return path
    for path in _SEVENZIP_HINTS:
        if path and os.path.isfile(path):
            return path
    return None


def seven_requires_password(seven, archive):
    """判断 7-Zip 能否不输入密码直接读取压缩包。

    返回 True（需要密码）/ False（未加密）/ None（无法判断）。
    """
    try:
        listing = subprocess.run(
            [seven, "l", "-slt", "-sccUTF-8", "-y", "-p__pwd_probe__", "--", archive],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=CREATE_NO_WINDOW,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None

    if listing.returncode == 0:
        text = listing.stdout.decode("utf-8", "replace")
        values = []
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.lower().startswith("encrypted ="):
                values.append(stripped.split("=", 1)[1].strip())
        if values:
            return any(value == "+" for value in values)
        # 某些格式的列表不显示 Encrypted 字段，退化为“无密码测试”
        try:
            test = subprocess.run(
                [seven, "t", "-y", "-bd", "--", archive],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
                timeout=300,
            )
            return test.returncode != 0
        except (OSError, subprocess.TimeoutExpired):
            return None

    # 列表失败通常说明是加密头（RAR 头加密 / 7z -mhe=on）
    return True


# ---------------------------------------------------------------------------
# 运行与进度
# ---------------------------------------------------------------------------

def _fmt_duration(seconds):
    seconds = int(seconds)
    hours, rem = divmod(seconds, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f"{hours:02d}:{minutes:02d}:{secs:02d}"
    return f"{minutes:02d}:{secs:02d}"


def _render_progress(label, done, total, started, final=False):
    elapsed = max(time.time() - started, 1e-9)
    rate = done / elapsed
    text = f"\r  {label}: {done:,}"
    if total:
        text += f"/{total:,} ({min(done / total * 100, 100):5.1f}%)"
    text += f"  {rate:,.0f} 次/秒  {_fmt_duration(elapsed)}"
    if final:
        text += "\n"
    sys.stdout.write(text)
    sys.stdout.flush()


def run_phase(label, kind, candidates, total, *, jobs, archive, member, seven, pwd_encoding):
    counter = mp.Value("Q", 0)

    if kind == "zip":
        initializer = _zip_init
        initargs = (archive, member, counter, pwd_encoding)
        worker = _zip_worker
        chunk_size = 400
    elif kind == "aes":
        initializer = _aes_init
        initargs = (archive, member, counter, pwd_encoding)
        worker = _aes_worker
        chunk_size = 400
    else:
        initializer = _seven_init
        initargs = (seven, archive, counter)
        worker = _seven_worker
        chunk_size = 2

    print(f"[*] 阶段：{label}（{total:,} 个候选）")
    started = time.time()
    last_print = 0.0
    found = None
    pool = mp.Pool(processes=jobs, initializer=initializer, initargs=initargs)
    try:
        for result in pool.imap_unordered(worker, chunked(candidates, chunk_size)):
            if result is not None:
                found = result
                break
            now = time.time()
            if now - last_print >= 0.25:
                _render_progress(label, counter.value, total, started)
                last_print = now
    finally:
        pool.terminate()
        pool.join()

    _render_progress(label, counter.value, total, started, final=True)
    return found


# ---------------------------------------------------------------------------
# 命令行入口
# ---------------------------------------------------------------------------

def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="压缩包密码恢复工具：内置字典 + 字典文件 + 暴力枚举，支持 ZIP/ZIP-AES/7z/RAR。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=r"""示例:
  解压密码查找器.exe 资料.zip
  解压密码查找器.exe 资料.zip -w passwords.txt
  解压密码查找器.exe 资料.zip --brute digits --min 4 --max 6
  解压密码查找器.exe 资料.rar -w passwords.txt
  解压密码查找器.exe 资料.7z -w passwords.txt --sevenzip "C:\Program Files\7-Zip\7z.exe"
""",
    )
    parser.add_argument("archive", help="压缩包路径")
    parser.add_argument("-w", "--wordlist", help="密码字典文件（每行一个密码）")
    parser.add_argument("--no-common", action="store_true", help="不尝试内置常用密码")
    parser.add_argument("-b", "--brute", choices=sorted(CHARSETS), help="暴力枚举字符集")
    parser.add_argument("--chars", help="自定义暴力字符集（设置后启用暴力枚举）")
    parser.add_argument("--min", dest="min_len", type=int, default=1, help="暴力枚举最小长度（默认 1）")
    parser.add_argument("--max", dest="max_len", type=int, default=6, help="暴力枚举最大长度（默认 6）")
    parser.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 4, help="并行进程数（默认 CPU 核心数）")
    parser.add_argument(
        "--pwd-encoding",
        default="auto",
        choices=["auto", "utf-8", "gbk", "gb18030", "latin-1"],
        help="ZIP 密码字节编码，auto 会尝试 UTF-8 和 GB18030（默认 auto）",
    )
    parser.add_argument(
        "--list-encoding",
        default="auto",
        choices=["auto", "utf-8", "gbk", "gb18030", "latin-1"],
        help="字典文件编码（默认 auto）",
    )
    parser.add_argument("--sevenzip", help="7z.exe / 7zz 的路径")
    parser.add_argument("-y", "--yes", action="store_true", help="跳过暴力枚举组合数的确认")
    return parser.parse_args(argv)


def _interactive_argv():
    """双击运行（无命令行参数）时，引导输入压缩包和字典路径。"""
    print("=" * 62)
    print("压缩包密码查找器")
    print("=" * 62)
    try:
        archive = input("压缩包路径（可直接拖入文件，直接回车退出）：").strip()
        archive = archive.strip('"').strip("'")
        if not archive:
            return None
        argv = [archive]
        wordlist = input("密码字典路径（可留空）：").strip().strip('"').strip("'")
        if wordlist:
            argv.extend(["-w", wordlist])
        else:
            answer = input("是否尝试 4-6 位纯数字密码？[y/N]：").strip().lower()
            if answer in ("y", "yes", "是"):
                argv.extend(["--brute", "digits", "--min", "4", "--max", "6", "-y"])
    except (EOFError, KeyboardInterrupt):
        print()
        return None
    return argv


def _setup_console():
    """统一控制台为 UTF-8，避免打包成 exe 后中文乱码。"""
    if os.name == "nt":
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleOutputCP(65001)
            kernel32.SetConsoleCP(65001)
        except Exception:
            pass
    for stream in (sys.stdout, sys.stdin):
        try:
            if stream is sys.stdout:
                stream.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
            else:
                stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def main(argv=None):
    _setup_console()

    if argv is None and len(sys.argv) == 1:
        argv = _interactive_argv()
        if argv is None:
            return 0

    args = parse_args(argv)
    archive = os.path.abspath(args.archive)
    if not os.path.isfile(archive):
        print(f"[!] 找不到文件：{archive}")
        return 2
    if args.min_len < 1 or args.max_len < args.min_len:
        print("[!] 长度范围无效：需要 --min >= 1 且 --max >= --min。")
        return 2
    if args.chars is not None and not args.chars:
        print("[!] --chars 不能为空。")
        return 2

    jobs = max(1, args.jobs)
    ext = Path(archive).suffix.lower()

    kind = None
    member = None
    if ext == ".zip":
        kind, member = probe_zip(archive)
        if kind == "none":
            print("[i] 这个 ZIP 里没有加密条目，无需密码。")
            return 1
        if kind == "bad":
            kind = "7z"
    elif ext in (".rar", ".7z"):
        kind = "7z"
    else:
        kind, member = probe_zip(archive)
        if kind == "none":
            print("[i] 压缩包里没有加密条目，无需密码。")
            return 1
        if kind == "bad":
            kind = "7z"

    seven = None
    if kind == "aes" and pyzipper is None:
        seven = find_7z(args.sevenzip)
        if seven is None:
            print("[!] 这个 ZIP 使用了 AES 加密，需要 pyzipper 或 7-Zip 才能测试密码。")
            print("    推荐：pip install pyzipper")
            print("    或者安装 7-Zip：https://www.7-zip.org/")
            return 2
        kind = "7z"
        member = None

    if kind == "7z":
        if seven is None:
            seven = find_7z(args.sevenzip)
        if seven is None:
            if ext == ".zip":
                print("[!] 该 ZIP 使用了 zipfile 不支持的加密/压缩方式，需要 7-Zip。")
            else:
                print("[!] 处理 RAR / 7z 压缩包需要 7-Zip。")
            print("    下载安装：https://www.7-zip.org/")
            print("    或用 --sevenzip 指定 7z.exe 路径。")
            return 2

        status = seven_requires_password(seven, archive)
        if status is False:
            print("[i] 压缩包未加密，无需破解。")
            return 1
        if status is None:
            print("[!] 无法确认压缩包是否加密，将继续尝试。")

    if kind == "zip":
        backend = "内置 ZIP 引擎（ZipCrypto）"
    elif kind == "aes":
        backend = "pyzipper（AES ZIP）"
    else:
        backend = f"7-Zip（{os.path.basename(seven)}）"

    print(f"[*] 压缩包：{archive}")
    print(f"[*] 破解引擎：{backend}")
    if member:
        print(f"[*] 校验条目：{member}")
    print(f"[*] 并行进程：{jobs}")

    phases = []

    if not args.no_common:
        common = list(builtin_passwords(archive))
        if common:
            phases.append(("内置常用密码", common, len(common)))

    if args.wordlist:
        wordlist = os.path.abspath(args.wordlist)
        if not os.path.isfile(wordlist):
            print(f"[!] 找不到字典文件：{wordlist}")
            return 2
        total = count_lines(wordlist)
        if total:
            phases.append((f"字典 {os.path.basename(wordlist)}", iter_wordlist(wordlist, args.list_encoding), total))
        else:
            print(f"[!] 字典文件为空：{wordlist}")

    brute_charset = args.chars if args.chars else (CHARSETS[args.brute] if args.brute else None)
    if brute_charset:
        brute_charset = "".join(dict.fromkeys(brute_charset))
        if not brute_charset:
            print("[!] 暴力枚举字符集为空。")
            return 2
        total = brute_count(brute_charset, args.min_len, args.max_len)
        if total > 2_000_000 and not args.yes:
            print(f"[!] 暴力枚举共有 {total:,} 个组合，可能非常耗时。")
            try:
                answer = input("    继续？[y/N] ").strip().lower()
            except EOFError:
                answer = ""
            if answer not in ("y", "yes"):
                print("    已取消。")
                return 1
        label = f"暴力枚举 {args.min_len}-{args.max_len} 位"
        phases.append((label, brute_passwords(brute_charset, args.min_len, args.max_len), total))

    if not phases:
        print("[!] 没有可用的密码候选：请用 -w 指定字典，或加 --brute / --chars。")
        return 2

    if kind == "7z":
        print("[!] 注意：7-Zip 每次尝试都要启动进程，速度远低于 ZIP 内置引擎。")

    overall_started = time.time()
    found = None
    try:
        for label, candidates, total in phases:
            found = run_phase(
                label,
                kind,
                candidates,
                total,
                jobs=jobs,
                archive=archive,
                member=member,
                seven=seven,
                pwd_encoding=args.pwd_encoding,
            )
            if found:
                break
    except KeyboardInterrupt:
        print("\n[!] 已中断。")
        return 130

    print()
    if found:
        if isinstance(found, tuple):
            password, encoding = found
        else:
            password, encoding = found, None
        suffix = f"（密码编码：{encoding}）" if encoding and encoding != "ascii" else ""
        print(f"[+] 找到密码：{password}{suffix}")
        print(f"[*] 总用时：{_fmt_duration(time.time() - overall_started)}")
        return 0

    print("[-] 未找到密码。")
    print("    可以换更大的字典，或用 --brute 指定字符集后重试。")
    print(f"[*] 总用时：{_fmt_duration(time.time() - overall_started)}")
    return 1


if __name__ == "__main__":
    mp.freeze_support()
    exit_code = main()
    if len(sys.argv) == 1:
        try:
            input("按回车退出...")
        except (EOFError, KeyboardInterrupt):
            pass
    raise SystemExit(exit_code)
