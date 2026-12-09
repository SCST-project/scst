"""Inventory source annotations and match reviewed diagnostics in external code."""

import re

from analyzer_policy import load_policy, source_policy
from lint_scope import C_LITERAL_OR_COMMENT, in_scope, tracked_sources


def source_exceptions(source, name, tool, checks):
    marker = "NOLINT" if tool == "clang-tidy" else "clang-suppress"
    if marker not in source:
        return []
    entries = []
    lines = source.split("\n")
    for token in C_LITERAL_OR_COMMENT.finditer(source):
        comment = token[0]
        if not comment.startswith(("/*", "//")) or marker not in comment:
            continue
        start = source.count("\n", 0, token.start()) + 1
        end = start + comment.count("\n")
        location = f"{name}:{start}"
        if (not comment.startswith("/*") or not comment.endswith("*/") or
                "\n".join(lines[start - 1:end]).strip() != comment):
            raise ValueError(f"{location}: expected a standalone {marker} comment")
        if tool == "clang-tidy":
            match = re.fullmatch(r"/\* NOLINTNEXTLINE\(([a-z][a-z0-9-]+)\) ([^\n]+?) \*/", comment)
            if not match or match[1] not in checks or comment.count(marker) != 1:
                raise ValueError(f"{location}: expected NOLINTNEXTLINE(enabled-check) and a reason")
            check, reason = match.groups()
            message = None
        else:
            body = "\n".join(re.sub(r"^\s*\* ?", "", line).strip()
                             for line in comment[2:-2].splitlines()).strip()
            reason, separator, diagnostic = body.partition("\nclang-suppress ")
            check, colon, message = diagnostic.partition(": ")
            if (not separator or not colon or not re.fullmatch(r"[a-zA-Z][\w.-]*", check)
                    or not message.strip() or comment.count(marker) != 1):
                raise ValueError(f"{location}: expected a reason followed by clang-suppress CHECK: MESSAGE")
            reason = " ".join(reason.splitlines())
            message = " ".join(message.splitlines())
        target = lines[end].strip() if end < len(lines) else ""
        if (not reason.strip() or not target or target.startswith(("/*", "//"))
                or start > 1 and lines[start - 2].endswith("\\")):
            raise ValueError(f"{location}: {marker} requires a reason and a following code line")
        entries.append(dict(file=name, line=end + 1, end_line=end + 1, scope="line",
                            rule=check, reason=reason.strip(), message=message))
    return entries


def declarations(root, paths, tool, policy):
    return [entry for path in paths
            for entry in source_exceptions(path.read_text(errors="surrogateescape"),
                                           path.relative_to(root).as_posix(), tool,
                                           policy.get("checks", ()))]


def inventory(root, tool):
    if (root / ".git").exists():
        paths = tracked_sources(root, tool)
    else:
        scope = source_policy(tool)
        paths = sorted(p for directory in scope["source_roots"] for p in (root / directory).rglob("*")
                       if p.is_file() and in_scope(p, root, tool, policy=scope))
    return declarations(root, paths, tool, load_policy(tool))


def anchored_exception(item, path, relative, rules):
    for rule in rules:
        if (rule["file"] != relative or rule["check"] != item["check"]
                or rule["message"] != item["message"]):
            continue
        # The final line of the unique reviewed excerpt is the diagnostic site.
        lines = [line.strip() for line in path.read_text(errors="surrogateescape").splitlines()]
        excerpt = rule["source"]
        matches = [i + len(excerpt) for i, line in enumerate(lines)
                   if line == excerpt[0] and lines[i:i + len(excerpt)] == excerpt]
        if matches == [item["line"]]:
            return rule["reason"]
    return None
