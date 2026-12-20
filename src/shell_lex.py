"""Small quote/heredoc-aware shell lexer for Bash and PowerShell command text (stdlib only).

Quoted text and heredoc / here-string bodies are data; $(...) and bash `...` bodies are returned separately so the
caller can inspect them too. Not a full shell parser: it only has to find real command words.
"""
import re

WRAPPERS = {"sudo", "command", "builtin", "exec", "nohup", "time", "env", "&", "xargs", "call"}
UNIX_SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}
PS_VALUED = {"-executionpolicy", "-ep", "-ex", "-windowstyle", "-w", "-outputformat", "-of", "-inputformat",
             "-if", "-configurationname", "-workingdirectory", "-wd", "-version", "-v", "-settingsfile"}
GIT_VALUED = {"-c", "--git-dir", "--work-tree", "--namespace", "--config-env"}


def lex(s, ps):
    """Split a command into [(previous separator, words)], an unquoted skeleton and inner command texts ($(..), `..`)."""
    commands, words, skeleton, inner, heredoc = [], [], [], [], []
    cur, sep, i, n = None, "", 0, len(s)

    def end_word():
        nonlocal cur
        if cur is not None:
            words.append(cur)
        cur = None

    def end_command(new):
        nonlocal words, sep
        end_word()
        if words:
            commands.append((sep, words))
        words, sep = [], new

    def closing(j, op, cl):  # index of the balanced closing character
        depth = 1
        while j < n:
            depth += (s[j] == op) - (s[j] == cl)
            if depth == 0:
                return j
            j += 1
        return n

    while i < n:
        c = s[i]
        if c in " \t\r":
            end_word()
            skeleton.append(" ")
            i += 1
        elif c == "\n":
            end_command("\n")
            skeleton.append("\n")
            i += 1
            for limit in heredoc:  # heredoc body is data: skip to the delimiter line
                while i < n:
                    j = s.find("\n", i)
                    j = n if j == -1 else j
                    line, i = s[i:j], j + 1
                    if line.strip() == limit:
                        break
            heredoc = []
        elif (c == "\\" and not ps or c == "`" and ps) and s[i + 1:i + 2] == "\n":
            i += 2  # line continuation
        elif c == "`" and ps:
            cur = (cur or "") + s[i + 1:i + 2]
            i += 2
        elif c == "'":
            j = s.find("'", i + 1)
            j = n if j == -1 else j
            cur = (cur or "") + s[i + 1:j]
            i = j + 1
        elif c == '"':
            esc = "`" if ps else "\\"
            buf, i = [], i + 1
            while i < n and s[i] != '"':
                if s[i] == esc and i + 1 < n and (ps or s[i + 1] in "$`\"\\\n"):  # in bash "..." a \ only escapes $ ` " \ newline
                    buf.append(s[i + 1])
                    i += 2
                elif s.startswith("$(", i):
                    j = closing(i + 2, "(", ")")
                    inner.append(s[i + 2:j])
                    buf.append(s[i:j + 1])
                    i = j + 1
                elif s[i] == "`" and not ps:
                    j = s.find("`", i + 1)
                    j = n if j == -1 else j
                    inner.append(s[i + 1:j])
                    i = j + 1
                else:
                    buf.append(s[i])
                    i += 1
            cur = (cur or "") + "".join(buf)
            i += 1
        elif ps and c == "@" and s[i + 1:i + 2] in ("'", '"') and s[i + 2:].lstrip(" \t\r")[:1] == "\n":
            end = s.find("\n" + s[i + 1] + "@", i)  # here-string body is data
            end = n if end == -1 else end
            cur = (cur or "") + s[i + 2:end]
            i = end + 3
        elif not ps and s.startswith("<<", i) and not s.startswith("<<<", i):
            end_word()
            i += 2 + (s[i + 2:i + 3] == "-")
            while i < n and s[i] in " \t":
                i += 1
            m = re.match(r"'([^']*)'|\"([^\"]*)\"|([^\s;|&<>()]+)", s[i:])
            if m:
                heredoc.append(next(g for g in m.groups() if g is not None).replace("\\", ""))
                i += m.end()
        elif s.startswith("&&", i) or s.startswith("||", i):
            end_command(s[i:i + 2])
            skeleton.append(" ")
            i += 2
        elif c == "&" and cur and cur.endswith(">") and skeleton[-1:] == [">"] and skeleton[-2:-1] != ["\\"]:
            cur += c  # 2>&1, >&2: fd duplication, not a separator/call operator (an escaped \> still splits: safe side)
            skeleton.append(c)
            i += 1
        elif c in ";|" or c == "&" and not ps:
            end_command(c)
            skeleton.append(" ")
            i += 1
        elif c == "&":  # PowerShell call operator
            end_word()
            words.append("&")
            i += 1
        elif c in "(){}":
            end_command(c)
            skeleton.append(c)
            i += 1
        elif c == "`":  # bash command substitution
            j = s.find("`", i + 1)
            j = n if j == -1 else j
            inner.append(s[i + 1:j])
            i = j + 1
        elif c == "$" and s[i + 1:i + 2] == "{":
            j = s.find("}", i)
            j = n - 1 if j == -1 else j
            cur = (cur or "") + s[i:j + 1]
            i = j + 1
        else:
            cur = (cur or "") + c
            skeleton.append(c)
            i += 1
    end_command("")
    return commands, "".join(skeleton), inner
