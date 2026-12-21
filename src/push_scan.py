"""Pre-push scan for personal data and secrets: the Python (Linux/macOS) twin of push_scan.ps1, standard library only.

Same rules (patterns.json), same range logic, same output and exit codes as push_scan.ps1; tests/test_push_scan.ps1 -Python
runs every case against both and compares them. Usage:
  python3 -I push_scan.py [--path <repo>] [--list <blocklist.txt>] [--quick [--remote <target>]] [--pre-push=<remote>]
Exit: 0 CLEAN, 1 findings, 2 usage/environment error (and any unexpected error: fail-closed).
shortcut: blocklist lines are Python regexes here (.NET-only syntax such as \\p{L} fails closed with exit 2); write portable ones.
"""
import sys


def stop(m):
    print(f"ERROR: {m}", file=sys.stderr)
    sys.exit(2)


try:
    import argparse
    import codecs
    import html
    import io
    import json
    import os
    import re
    import signal
    import socket
    import subprocess
    import uuid
    import zipfile
    import zlib
except BaseException as e:
    stop(f"scanner could not load ({type(e).__name__})")

HERE = os.path.dirname(os.path.abspath(__file__))
WINDOWS = os.name == "nt"
MB = 1024 * 1024
MAX_BLOB, MAX_ENTRY, MAX_TOTAL, MAX_ENTRIES = 50 * MB, 16 * MB, 64 * MB, 10000  # zip bomb limits, as in push_scan.ps1
LINES = re.compile(r"\r?\n")  # LF only: text after a lone CR stays on its diff line (push_scan.ps1 G-Lines does the same)


def find_exe(name):
    """Absolute path from PATH only: relative entries (and the current folder, which is the scanned repo) are never searched."""
    exts = [e for e in os.environ.get("PATHEXT", ".EXE").split(os.pathsep) if e] if WINDOWS else [""]
    for d in os.environ.get("PATH", "").split(os.pathsep):
        if not os.path.isabs(d):
            continue
        for e in exts:
            p = os.path.join(d, name + e)
            if os.path.isfile(p) and os.access(p, os.X_OK):
                return p
    return None


def out_lines(b):
    t = b.decode("utf-8", "replace")
    parts = LINES.split(t)
    return parts[:-1] if parts and parts[-1] == "" else parts


class Scanner:
    def __init__(self, a):
        self.a = a
        self.findings = []
        self.git = find_exe("git")
        if not self.git:
            stop("git not found on PATH")
        # The path may come from repo content: settings in .git/config that run code are disabled (see push_scan.ps1)
        self.gs = ["--no-replace-objects", "-c", "core.fsmonitor=false", "-c", f"core.hooksPath={os.devnull}",
                   "-c", "core.quotepath=off", "-c", "log.showSignature=false"]
        p = self.run_git(["-C", a.path, "rev-parse", "--show-toplevel"], quiet=True)
        root = out_lines(p.stdout)[0] if p.returncode == 0 and p.stdout.strip() else ""
        if not root:
            stop(f"not a git repository: {a.path}")
        self.root = root
        self.load_rules()

    def run_git(self, args, quiet=False):
        return subprocess.run([self.git] + self.gs + args, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL if quiet else None, stdin=subprocess.DEVNULL)

    def g(self, *args, quiet=False):
        """(exit code, output lines) of git in the repo."""
        p = self.run_git(["-C", self.root] + list(args), quiet)
        return p.returncode, out_lines(p.stdout)

    def g1(self, *args, quiet=False):
        code, lines = self.g(*args, quiet=quiet)
        return lines[0] if code == 0 and lines else ""

    def same(self, x, y):
        return x.lower() == y.lower() if WINDOWS else x == y  # Windows: case-insensitive like the PowerShell HashSet

    def load_rules(self):
        try:
            with open(os.path.join(HERE, "patterns.json"), encoding="utf-8-sig") as f:
                cfg = json.load(f)
            self.rules = [(str(r["name"]), re.compile(str(r["re"])), False) for r in cfg["rules"]]
            self.allowed = re.compile(str(cfg["allowedEmail"]), re.I)  # PowerShell -match ignores case
            if not self.rules:
                raise ValueError("empty")
        except Exception:
            stop("patterns.json missing or broken next to the scanner; reinstall")
        # local user/machine name read at run time, never written to a file; names shorter than 3 characters cause false positives
        user = os.environ.get("USERNAME") or os.environ.get("USER") or os.environ.get("LOGNAME")
        host = os.environ.get("COMPUTERNAME") or (None if WINDOWS else socket.gethostname().split(".")[0])
        for name, v in (("local user name", user), ("machine name", host)):
            if v and len(v) >= 3:
                self.rules.append((name, re.compile(r"(?<![A-Za-z0-9])" + re.escape(v) + r"(?![A-Za-z0-9])", re.I), False))
        repo = os.path.basename(self.root.rstrip("/\\"))
        self.exempt = []
        try:
            with open(self.a.list, encoding="utf-8-sig") as f:
                lines = f.read().splitlines()
        except OSError:
            stop(f"blocklist not found: {self.a.list} (copy blocklist.example.txt there and fill it in)")
        for n, s in enumerate(lines, 1):
            s = s.strip()
            if not s or s.startswith("#"):
                continue
            if s.startswith("!"):
                y = s[1:].replace("\\", "/")
                if self.same(y[:len(repo) + 1], repo + "/"):
                    self.exempt.append(y[len(repo) + 1:])
                continue
            try:
                r = re.compile(s, re.I)
            except re.error:
                stop(f"blocklist line {n} is not a valid regex")
            self.rules.append((f"blocklist line {n}", r, True))

    def is_exempt(self, file):
        return any(self.same(file, e) for e in self.exempt)

    def scan(self, where, text, rules=None, file=""):
        for name, r, listed in (self.rules if rules is None else rules):
            if listed and file and self.is_exempt(file):
                continue
            for m in r.finditer(text):
                if name == "email" and self.allowed.search(m.group()):
                    continue
                self.findings.append(f"{where}: {name} ({m.group()[:3]}***)")
                break

    # 1) tracked files (working tree; binary files skipped). Skipped in --quick / --pre-push.
    def tracked(self):
        p = self.run_git(["-C", self.root, "ls-files", "-z"])
        for d in [x for x in p.stdout.decode("utf-8", "replace").split("\0") if x]:
            self.scan(f"{d} (file name)", d)
            full = os.path.join(self.root, d)
            if not os.path.isfile(full):
                continue
            with open(full, "rb") as f:
                b = f.read()
            if b"\0" in b[:8000]:
                continue
            text = b.decode("utf-8", "replace")
            hit = [r for r in self.rules if r[1].search(text)]  # whole file first: no line loop for clean files
            if not hit:
                continue
            for i, line in enumerate(re.split(r"\r?\n", text)):
                self.scan(f"{d}:{i + 1}", line, hit, d)

    # 2b) compressed blobs: ZIP entries/names and PNG text chunks (see push_scan.ps1 for the rules)
    @staticmethod
    def capped_inflate(d, at, cap):  # zlib stream at `at`: 2-byte header, then raw deflate
        if at + 2 > len(d):
            raise ValueError("bad compressed PNG text")
        x = zlib.decompressobj(-15).decompress(d[at + 2:], cap + 1)
        if len(x) > cap:
            raise ValueError("size limit exceeded (possible zip bomb)")
        return x

    def scan_extracted(self, where, t, file):
        if re.match(r"\s*<", t):  # XML: tags removed too (Word splits one word over several tags)
            t += "\n" + html.unescape(re.sub(r"<[^>]*>", "", t))
        self.scan(where, t, None, file)

    @staticmethod
    def decode_bom(x):  # like .NET StreamReader(UTF8, detectEncodingFromByteOrderMarks)
        for bom, enc in ((codecs.BOM_UTF32_LE, "utf-32-le"), (codecs.BOM_UTF32_BE, "utf-32-be"), (codecs.BOM_UTF8, "utf-8"),
                         (codecs.BOM_UTF16_LE, "utf-16-le"), (codecs.BOM_UTF16_BE, "utf-16-be")):
            if x.startswith(bom):
                return x[len(bom):].decode(enc, "replace")
        return x.decode("utf-8", "replace")

    def read_zip(self, b, where, file):
        with zipfile.ZipFile(io.BytesIO(b)) as za:
            entries = za.infolist()
            if len(entries) > MAX_ENTRIES:
                raise ValueError(f"more than {MAX_ENTRIES} entries")
            left = MAX_TOTAL
            for e in entries:
                self.scan(f"{where}!{e.filename} (entry name)", e.filename, None, file)
                if e.filename.endswith("/"):
                    continue
                cap = min(MAX_ENTRY, left)
                with za.open(e) as s:  # headers are not trusted: decompressed bytes are counted
                    x = s.read(cap + 1)
                if len(x) > cap:
                    raise ValueError("size limit exceeded (possible zip bomb)")
                left -= len(x)
                t = self.decode_bom(x)
                if "\0" not in t:  # NUL: binary entry (image...)
                    self.scan_extracted(f"{where}!{e.filename}", t, file)

    def read_png(self, b, where, file):
        i, left = 8, MAX_TOTAL
        while True:
            if i + 12 > len(b):
                raise ValueError("truncated PNG (no IEND)")
            ln = int.from_bytes(b[i:i + 4], "big")
            typ = b[i + 4:i + 8].decode("ascii", "replace")
            p = i + 8
            if p + ln + 4 > len(b):
                raise ValueError(f"truncated PNG chunk {typ}")
            if typ == "IEND":
                return
            if typ in ("tEXt", "zTXt", "iTXt", "eXIf"):
                d = b[p:p + ln]
                k = d.find(b"\0")
                head, body = len(d), ""
                if typ == "zTXt":
                    if k < 0:
                        raise ValueError("bad zTXt chunk")
                    head = k
                    x = self.capped_inflate(d, k + 2, left)
                    left -= len(x)
                    body = x.decode("latin-1")
                elif typ == "iTXt":
                    if k < 0 or k + 3 > len(d):
                        raise ValueError("bad iTXt chunk")
                    l = d.find(b"\0", k + 3)
                    tk = d.find(b"\0", l + 1) if l >= 0 else -1
                    if tk < 0:
                        raise ValueError("bad iTXt chunk")
                    head = tk + 1
                    if d[k + 1] == 1:
                        x = self.capped_inflate(d, head, left)
                        left -= len(x)
                    else:
                        x = d[head:]
                    body = x.decode("utf-8", "replace")
                self.scan_extracted(f"{where} ({typ})", d[:head].decode("latin-1").replace("\0", " ") + "\n" + body, file)
            i = p + ln + 4

    def scan_blobs(self, blobs):
        p = subprocess.Popen([self.git] + self.gs + ["-C", self.root, "cat-file", "--batch"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        out = p.stdout

        def exact(n):
            b = out.read(n)
            if len(b) != n:
                stop("git cat-file ended early; scan incomplete")
            return b

        try:
            for h, file, sha in blobs:
                p.stdin.write(f"{sha}\n".encode())
                p.stdin.flush()  # one object at a time: cat-file flushes after each
                hdr = out.readline()
                if not hdr.endswith(b"\n"):
                    stop("git cat-file ended early; scan incomplete")
                f = hdr[:-1].decode("ascii", "replace").split(" ")
                if len(f) != 3 or f[1] != "blob":
                    stop(f"could not read blob {sha}; scan incomplete")
                size = int(f[2])
                b = exact(8 if size > MAX_BLOB else size) if size else b""
                rest = size - len(b)
                while rest > 0:
                    rest -= len(exact(min(rest, MB)))
                exact(1)  # LF after the content
                kind = "ZIP" if b[:4] == b"PK\x03\x04" else "PNG" if b[:8] == b"\x89PNG\r\n\x1a\n" else None
                if not kind:
                    continue
                where = f"commit {h}:{file}"
                try:
                    if size > MAX_BLOB:
                        raise ValueError(f"larger than {MAX_BLOB // MB} MB")
                    (self.read_zip if kind == "ZIP" else self.read_png)(b, where, file)
                except Exception as e:  # broken/encrypted/oversized: a finding, never a silent pass
                    if not self.is_exempt(file):
                        msg = re.sub(r"\s+", " ", str(e) or type(e).__name__)
                        self.findings.append(f"{where}: unreadable {kind}, not scanned ({msg})")
        finally:
            p.stdin.close()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()

    def remote_name(self, t):
        """URL/path equal to a configured remote's url (not pushurl) -> that remote (same as Remote-Name in push_scan.ps1)."""
        if not t or self.g1("config", "--get", f"remote.{t}.url", quiet=True):
            return t
        for line in self.g("config", "--get-regexp", r"^remote\..+\.url$", quiet=True)[1]:
            k, _, v = line.partition(" ")  # key has no space, the value may
            m = re.fullmatch(r"remote\.([^*?\[\\]+)\.url", k)  # glob characters would widen --remotes=
            if v == t and m:
                return m.group(1)
        return t

    # 2) unpushed commits: --pre-push uses the refs git gives; otherwise @{u}..HEAD if an upstream exists, else HEAD --not --remotes
    def commit_range(self):
        a = self.a
        if a.pre_push is not None:
            if not a.pre_push or a.pre_push.startswith("-"):
                stop("invalid remote name")  # must not reach git log as an option
            plus, minus = [], []
            sha = re.compile(r"[0-9a-f]{40,64}", re.I)
            for s in re.split(r"\r?\n", sys.stdin.buffer.read().decode("utf-8", "replace")):
                if not s.strip():
                    continue
                p = s.split(" ")
                if len(p) != 4 or not sha.fullmatch(p[1]) or not sha.fullmatch(p[3]):
                    stop("could not parse pre-push input")
                if re.fullmatch(r"0+", p[1]):
                    continue  # ref deletion: no commits are sent
                plus.append(p[1])
                if not re.fullmatch(r"0+", p[3]) and self.g("cat-file", "-e", f"{p[3]}^{{commit}}", quiet=True)[0] == 0:
                    minus.append(f"^{p[3]}")
                if self.g1("cat-file", "-t", p[1]) == "tag":
                    self.scan(f"tag {p[0]}", "\n".join(self.g("cat-file", "tag", p[1])[1]))  # tagger + message
            # new branch/tag: every commit not on <remote>; after --not a ^ flips back, so the minus list comes first
            return plus + minus + ["--not", f"--remotes={self.remote_name(a.pre_push)}"] if plus else []
        if self.g("rev-parse", "--verify", "-q", "HEAD", quiet=True)[0] != 0:
            return []
        if a.quick:
            t = a.remote
            if t is None:  # git's default push remote
                b = self.g1("symbolic-ref", "--short", "-q", "HEAD", quiet=True)
                t = next((v for v in (self.g1("config", "--get", k, quiet=True) for k in
                                      (f"branch.{b}.pushRemote", "remote.pushDefault", f"branch.{b}.remote")) if v), "") or "origin"
            t = self.remote_name(t)
            # only a configured remote without glob characters is excluded; anything else excludes nothing (scans more)
            ok = t and not re.search(r"[*?\[\\]", t) and self.g1("config", "--get", f"remote.{t}.url", quiet=True)
            return ["HEAD", "--branches", "--tags"] + (["--not", f"--remotes={t}"] if ok else [])
        code, up = self.g("rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}", quiet=True)
        # upstream name comes from .git/config: --end-of-options keeps a name like '--output=x' from becoming a git log option
        return ["--end-of-options", f"{up[0]}..HEAD"] if code == 0 and up and up[0] else ["HEAD", "--not", "--remotes"]

    def commits(self, rng):
        mk = "@@" + uuid.uuid4().hex  # random marker per run: a commit message line cannot fake the end of the message block
        h = mode = file = ""
        no = 0
        self.added, blobs, seen = set(), [], set()
        hunk = re.compile(r"@@ -\d+(,\d+)? \+(\d+)", re.I)
        raw = re.compile(r":\d{6} (\d{6}) \S+ ([0-9a-f]{40,64}) \S+\t(?:.*\t)?(.*)$", re.I)
        code, lines = self.g("log", "-p", "--raw", "--no-abbrev", "--text", "--root", "--diff-merges=first-parent", "--no-color",
                             "--no-ext-diff", "--no-textconv", f"--format={mk} C %h%n{mk} A %an <%ae> / %cn <%ce>%n%B{mk} E", *rng)
        for s in lines:
            if s.startswith(f"{mk} C "):
                h, mode = s[len(mk) + 3:len(mk) + 15], "message"
                continue
            if s.startswith(f"{mk} A "):
                self.scan(f"commit {h} (author)", s[len(mk) + 3:])
                continue
            if mode == "message":
                if s == f"{mk} E":
                    mode = "header"
                else:
                    self.scan(f"commit {h} (message)", s)
                continue
            if s.startswith("diff --git "):
                mode = "header"
                self.scan(f"commit {h} (file name)", s[11:])
                continue
            if mode == "header":
                m = raw.match(s)
                if m:  # raw line; rename/copy: last path is the new one
                    if m[1] not in ("000000", "160000") and m[2] not in seen:
                        seen.add(m[2])
                        blobs.append((h, m[3], m[2]))
                elif s.startswith("+++ "):
                    file = re.sub(r"^b/", "", s[4:].rstrip("\t"), count=1, flags=re.I)  # git appends a tab to names with spaces
                else:
                    m = hunk.match(s)
                    if m:
                        no, mode = int(m[2]), "hunk"
                continue
            m = hunk.match(s)  # hunk: '+++ x' here is an added line '++ x', not a file header
            if m:
                no = int(m[2])
            elif s.startswith("+"):
                self.added.add(h)
                self.scan(f"commit {h}:{file}:{no}", s[1:], None, file)
                no += 1
            elif s.startswith(" "):
                no += 1
        if code != 0:
            stop(f"git log failed (code {code}); scan incomplete")  # must not end as a silent CLEAN
        if blobs:
            self.scan_blobs(blobs)

    # 3) optional gitleaks over the same range (see push_scan.ps1 for why each option is there)
    def gitleaks(self, rng):
        gl = find_exe("gitleaks")
        if not gl:
            hint = "winget install --id Gitleaks.Gitleaks -e" if WINDOWS else "see github.com/gitleaks/gitleaks"
            print(f"NOTE: gitleaks not found on PATH; only built-in rules were used (recommended: {hint})")
            return
        revs = []
        for a in rng:
            if a == "--end-of-options":
                continue
            if re.match(r"--remotes=.*[\s\"\\]", a):
                continue  # a URL/path target matches no remote-tracking ref anyway
            if re.search(r"[\s\"\\]|^-(?!-(not|branches|tags|remotes(=\S+)?)$)", a):
                stop("unexpected revision argument for gitleaks; scan incomplete")  # gitleaks splits --log-opts on spaces
            revs.append(a)
        git_dir = self.g1("rev-parse", "--absolute-git-dir")
        if not git_dir:
            stop("git dir not found; scan incomplete")
        if os.path.lexists(os.path.join(git_dir, ".gitleaksignore")):  # gitleaks has no switch to skip this file
            stop(f".gitleaksignore can hide gitleaks findings; move its lines to the install folder's .gitleaksignore and remove it from {git_dir}")
        timeout = self.a.gitleaks_timeout
        args = [gl, "git", "--log-opts=--root --text --diff-merges=first-parent --no-ext-diff --no-textconv --no-show-signature "
                + " ".join(revs), "--config", os.path.join(HERE, "gitleaks-default.toml"), "--gitleaks-ignore-path", HERE,
                "--ignore-gitleaks-allow", "--redact", "--no-banner", "--no-color", "--log-level", "info", "--exit-code", "3",
                "--timeout", str(timeout), git_dir]
        env = dict(os.environ, GIT_NO_REPLACE_OBJECTS="1")
        p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, env=env,
                             start_new_session=not WINDOWS)
        try:
            so, eo = p.communicate(timeout=timeout + 5)
        except subprocess.TimeoutExpired:
            if WINDOWS:
                subprocess.run(["taskkill.exe", "/T", "/F", "/PID", str(p.pid)], capture_output=True)
            else:
                os.killpg(p.pid, signal.SIGKILL)  # whole process group: gitleaks' own git children too
            p.kill()
            stop("gitleaks timed out; scan incomplete")
        log = eo.decode("utf-8", "replace") + "\n" + so.decode("utf-8", "replace")
        err = re.search(r"(?m)^.*\b(ERR|FTL)\b.*$", log)
        if err:
            stop(f"gitleaks reported an error; scan incomplete: {err.group()[:300]}")
        cm = re.search(r"(\d+) commits scanned", log)
        if not cm or int(cm[1]) < len(self.added):
            stop(f"gitleaks scanned fewer commits than expected ({len(self.added)}); scan incomplete")
        if p.returncode == 3:
            self.findings.append("gitleaks: leaks found in the pushed commits (details: gitleaks git -v)")
        elif p.returncode != 0:
            stop(f"gitleaks failed (code {p.returncode}); scan incomplete")

    def main(self):
        if not self.a.quick and self.a.pre_push is None:
            self.tracked()
        rng = self.commit_range()
        self.added = set()
        if rng:
            self.commits(rng)
            self.gitleaks(rng)
        sys.stdout.flush()
        if self.findings:
            print("\n".join(self.findings))
            print(f"FINDINGS: {len(self.findings)} (do not push; fix it or clean the history)")
            return 1
        print("CLEAN")
        return 0


def main():
    for s in (sys.stdout, sys.stderr):
        s.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--path", default=os.getcwd())
    ap.add_argument("--list", default=os.path.join(os.path.expanduser("~"), ".agent-push-sentry", "blocklist.txt"))
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--remote")
    ap.add_argument("--pre-push", dest="pre_push")
    ap.add_argument("--gitleaks-timeout", dest="gitleaks_timeout", type=int, default=30)
    a = ap.parse_args()  # usage error: argparse exits 2
    if not os.path.isfile(a.list):
        stop(f"blocklist not found: {a.list} (copy blocklist.example.txt there and fill it in)")
    sys.exit(Scanner(a).main())


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except BaseException as e:  # any unexpected error must not end as CLEAN or exit 1
        print(f"ERROR: scanner failed ({type(e).__name__}); scan incomplete", file=sys.stderr)
        sys.exit(2)
