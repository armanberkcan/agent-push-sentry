"""Adds/removes the agent-push-sentry PreToolUse entry in Claude Code settings.json; all other content is kept.

Usage: py -3 -I claude_settings.py check  <settings.json>
       py -3 -I claude_settings.py add    <settings.json> <hook command> <backup path>
       py -3 -I claude_settings.py remove <settings.json> <backup path or ->
add: the file is copied to <backup path> before it is changed; an existing entry of ours is not added twice
(an older one without onFailure gets it: prints updated).
remove: if the result equals the backup's content, the backup's exact bytes are restored; '-' means the file did not
exist before install, so an empty result deletes it.
Exit: 0 done (prints added/unchanged/removed), 2 settings file is not valid JSON or has an unexpected shape (file untouched).
"""
import json
import os
import shutil
import sys

MARKER = ".agent-push-sentry"


def load(path):
    """(data, raw bytes); data None if missing. ValueError if not a JSON object."""
    if not os.path.exists(path):
        return None, None
    with open(path, "rb") as f:
        raw = f.read()
    text = raw.decode("utf-8-sig")
    data = json.loads(text) if text.strip() else {}
    if not isinstance(data, dict):
        raise ValueError("top level is not an object")
    hooks = data.get("hooks", {})
    if not isinstance(hooks, dict) or not isinstance(hooks.get("PreToolUse", []), list):
        raise ValueError("hooks/PreToolUse has an unexpected shape")
    return data, raw


def ours(h):
    c = h.get("command", "") if isinstance(h, dict) else ""
    return MARKER in c.replace("\\", "/") and "claude_hook.py" in c


def save(path, data, raw):
    text = json.dumps(data, indent=2, ensure_ascii=False)  # same layout Claude Code writes (JSON.stringify indent 2)
    if raw is not None:
        if raw.endswith(b"\n"):
            text += "\n"
        if b"\r\n" in raw:
            text = text.replace("\n", "\r\n")
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "wb") as f:
        f.write(text.encode("utf-8"))


def add(path, command, backup):
    data, raw = load(path)
    pre = (data or {}).get("hooks", {}).get("PreToolUse", [])
    mine = [h for g in pre if isinstance(g, dict) and isinstance(g.get("hooks"), list) for h in g["hooks"] if ours(h)]
    if mine and all(h.get("onFailure") == "block" for h in mine):
        return "unchanged"
    if raw is not None:
        shutil.copyfile(path, backup)
    data = data if data is not None else {}
    for h in mine:  # entry from an older install: add the missing field, keep the rest
        h["onFailure"] = "block"
    if not mine:
        # onFailure block: if the hook cannot start, crashes or times out, the call is denied instead of passing
        entry = {"matcher": "Bash|PowerShell",
                 "hooks": [{"type": "command", "command": command, "timeout": 60, "onFailure": "block"}]}
        data.setdefault("hooks", {}).setdefault("PreToolUse", []).append(entry)
    save(path, data, raw)
    return "updated" if mine else "added"


def remove(path, backup):
    data, raw = load(path)
    if data is None:
        return "unchanged"
    hooks = data.get("hooks", {})
    pre = hooks.get("PreToolUse", [])
    kept = []
    for g in pre:
        if isinstance(g, dict) and isinstance(g.get("hooks"), list) and any(ours(h) for h in g["hooks"]):
            g = dict(g, hooks=[h for h in g["hooks"] if not ours(h)])
            if not g["hooks"]:
                continue
        kept.append(g)
    if kept == pre:
        return "unchanged"
    hooks["PreToolUse"] = kept
    if not kept:
        del hooks["PreToolUse"]
    if not hooks and "hooks" in data:
        del data["hooks"]
    if backup == "-":
        if not data:
            os.remove(path)
            return "removed"
    elif os.path.exists(backup):
        try:
            old, old_raw = load(backup)
        except ValueError:
            old = None
        if old == data:
            with open(path, "wb") as f:
                f.write(old_raw)
            return "removed"
    save(path, data, raw)
    return "removed"


def main(argv):
    try:
        if argv[0] == "check" and len(argv) == 2:
            load(argv[1])
            print("ok")
        elif argv[0] == "add" and len(argv) == 4:
            print(add(*argv[1:]))
        elif argv[0] == "remove" and len(argv) == 3:
            print(remove(*argv[1:]))
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except (ValueError, UnicodeDecodeError) as e:
        print(f"ERROR: {argv[1]} is not valid Claude Code settings JSON ({e}); not changed.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:] or [""]))
