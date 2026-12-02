#!/usr/bin/env python3
"""
Apply a unified diff to one file, requiring every hunk to apply exactly once.

Usage: apply_patch_once.py <patch> <input> <output>

Each hunk of the patch is located by its complete "before" text (its context
lines and the lines it removes), ignoring the line numbers in the hunk header.
That text must occur exactly once in the file at the time the hunk is applied;
it is then replaced by the hunk's "after" text (context and added lines).
Nothing is fuzzy: a hunk whose text is not found, or is found more than once,
is reported, and no output is written if any hunk fails.

This is stricter than 'patch --fuzz=0', which accepts a hunk at the nearest
matching position even if its text occurs more than once. The same patch file
can still be applied with 'patch --fuzz=0' for inspection.

Lines are compared exactly, including trailing blanks. Text in front of the
first '--- ' line of the patch is a free-form description and is ignored.
"""

import sys


def read_lines(path):
    with open(path, "r", encoding="utf-8", errors="surrogateescape", newline="") as f:
        return f.read().splitlines(keepends=True)


def parse_hunks(patch_lines):
    """Return a list of (header, before_lines, after_lines) tuples."""
    hunks = []
    i = 0
    n = len(patch_lines)
    # Skip the description and the file header
    while i < n and not patch_lines[i].startswith("--- "):
        i += 1
    if i >= n or i + 1 >= n or not patch_lines[i + 1].startswith("+++ "):
        raise ValueError("no unified diff file header ('--- '/'+++ ') found")
    i += 2
    while i < n:
        line = patch_lines[i]
        if not line.startswith("@@"):
            if line.strip() == "":
                i += 1
                continue
            raise ValueError("unexpected line outside a hunk: %r" % line)
        header = line.rstrip("\r\n")
        i += 1
        before, after = [], []
        while i < n and not patch_lines[i].startswith("@@"):
            body = patch_lines[i]
            tag, text = body[:1], body[1:]
            if tag == " ":
                before.append(text)
                after.append(text)
            elif tag == "-":
                before.append(text)
            elif tag == "+":
                after.append(text)
            elif tag == "\\":
                pass  # "\ No newline at end of file"
            else:
                raise ValueError("bad line in hunk %s: %r" % (header, body))
            i += 1
        hunks.append((header, before, after))
    return hunks


def find_all(lines, block):
    """Return the start indices of every occurrence of block in lines."""
    if not block:
        return []
    first = block[0]
    m = len(block)
    return [k for k in range(len(lines) - m + 1)
            if lines[k] == first and lines[k:k + m] == block]


def main(argv):
    if len(argv) != 4:
        sys.stderr.write(__doc__)
        return 1
    patch_path, in_path, out_path = argv[1:]
    hunks = parse_hunks(read_lines(patch_path))
    text = read_lines(in_path)
    errors = 0
    for number, (header, before, after) in enumerate(hunks, 1):
        hits = find_all(text, before)
        if len(hits) != 1:
            sys.stderr.write("[-] hunk %d (%s): its text occurs %d times, expected exactly once\n"
                             % (number, header, len(hits)))
            errors += 1
            continue
        k = hits[0]
        text[k:k + len(before)] = after
    if errors:
        sys.stderr.write("[-] %d of %d hunks did not apply; no output written\n" % (errors, len(hunks)))
        return 2
    with open(out_path, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
        f.writelines(text)
    sys.stderr.write("[+] %d hunks applied, each exactly once\n" % len(hunks))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
