#!/usr/bin/env python3
"""
kwscan - keyboard walk detector.

Scans lines (stdin or file) for keyboard walk patterns, e.g.:
    qwerty, 1qaz2wsx, !@#$%, asdfghjkl, zaq12wsx

Walk length can be bounded: --min sets the shortest reportable walk
(default 4); --max optionally stops the search inside a run as soon as
a walk of that length is reached. E.g. --max 3 finds popular 3-key
walks ('qwe', 'zaq') and ignores whatever continues after them.

Default mode: prints the matched walk pattern (or the full line with
--full) for each hit, in input order. Lines without a walk are
discarded. Statistics go to stderr at the end (progress every 30 s).

Input hygiene: every line must be valid UTF-8 (optionally printable
ASCII only). Lines that fail strict UTF-8 decoding — e.g. UTF-16 or
binary content — are counted and dropped, never processed.

Output hygiene: stdout is always written as UTF-8 with Unix (LF) line
endings, regardless of platform, so redirected output is byte-clean.

Ranked mode (-r N): collects walk patterns with their counts (at most
N distinct patterns kept in memory) and prints the patterns sorted by
frequency, highest count first. With --counts, each output line is
"count<TAB>walk"; without it, only the bare walk strings.

Examples:
    cat wordlist.txt | kwscan -c 8
    kwscan -f rockyou.txt -c 16 --full --min 4 > hits.txt
    kwscan -f dump.txt -c 16 -r 10000 --counts > ranked.tsv
    kwscan -f dump.txt -c 16 -r 10000 --counts --min 3 --max 3
"""

import argparse
import io
import os
import re
import sys
import time
from collections import Counter, deque
from concurrent.futures import ProcessPoolExecutor
from itertools import islice

# ---------------------------------------------------------------------------
# Keyboard model
# ---------------------------------------------------------------------------

# Base keys per physical row, in order (ANSI-ish QWERTY).
# Note: the backslash key sits at the right end of the top letter row.
ROWS = [
    "`1234567890-=",
    "qwertyuiop[]\\",
    "asdfghjkl;'",
    "zxcvbnm,./",
]

# Horizontal stagger of each row relative to the digit row.
ROW_OFFSETS = [0.0, 0.25, 0.75, 1.0]

# Shifted characters mapped back to their base key, so "!@#$" matches "1234".
SHIFT_MAP = {
    "~": "`", "!": "1", "@": "2", "#": "3", "$": "4", "%": "5",
    "^": "6", "&": "7", "*": "8", "(": "9", ")": "0", "_": "-",
    "+": "=", "{": "[", "}": "]", "|": "\\", ":": ";", '"': "'",
    "<": ",", ">": ".", "?": "/",
}

# UTF-8 BOM bytes, stripped from the first line of input.
BOM = b"\xef\xbb\xbf"

# Byte-clean stdout: UTF-8 + LF line endings regardless of platform.
OUT = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", newline="\n")


def _build_adjacency():
    """Return dict: base key -> set of adjacent base keys."""
    positions = {}
    for y, (row, off) in enumerate(zip(ROWS, ROW_OFFSETS)):
        for x, ch in enumerate(row):
            positions[ch] = (off + x, y)

    adj = {}
    for a, (xa, ya) in positions.items():
        near = set()
        for b, (xb, yb) in positions.items():
            if a == b:
                continue
            dx, dy = abs(xa - xb), abs(ya - yb)
            # horizontal neighbour (dy=0) or staggered diagonal (dy=1)
            if (dy == 0 and dx <= 1.0) or (dy == 1 and dx <= 1.0):
                near.add(b)
        adj[a] = near
    return adj


ADJACENT = _build_adjacency()


def normalize(ch):
    """Map a raw character to its base keyboard key, or None.

    Defensive: if a shifted character maps to a key that is not on the
    board, return None rather than a key missing from the adjacency
    table (prevents KeyError downstream).
    """
    if ch.isupper():
        ch = ch.lower()
    elif ch in SHIFT_MAP:
        ch = SHIFT_MAP[ch]
    return ch if ch in ADJACENT else None


_CAND_CACHE = {}


def candidate_regex(min_len):
    """Regex matching runs of >= min_len keyboard-board characters.

    Built from every character that normalize() can map onto the board
    (base keys, their uppercase forms, and shifted symbols). This is
    the cheap C-speed prefilter; detailed pair-checking happens only
    inside the matched runs.
    """
    rx = _CAND_CACHE.get(min_len)
    if rx is None:
        chars = set(ADJACENT) | set(SHIFT_MAP)
        chars |= {c.upper() for c in ADJACENT if c.isalpha()}
        cls = "[" + "".join(sorted(map(re.escape, chars))) + "]"
        rx = re.compile(cls + "{%d,}" % min_len)
        _CAND_CACHE[min_len] = rx
    return rx


def longest_walk_in(text, min_len, max_len):
    """Return the longest keyboard walk substring in *text*, or None.

    A walk is a run of >= min_len characters where every consecutive
    pair sits on horizontally or diagonally adjacent keys. Repeats of
    the same key ('ss' in 'password') break the run, and both travel
    directions count, so 'qaz' and 'zaq1' both qualify.

    If max_len is set, the search inside a run stops as soon as that
    walk length is reached and the first max_len characters of the run
    are returned. E.g. max_len=3 on 'qwertyui' yields 'qwe' — the tail
    'rtyui' is ignored, which keeps 3-key walk statistics clean.
    """
    best_start, best_len = 0, 0
    run_start, run_len = 0, 1
    prev_key = None
    for i, ch in enumerate(text):
        key = normalize(ch)
        if key is None:
            run_start, run_len, prev_key = i + 1, 0, None
            continue
        if prev_key is not None and key != prev_key and key in ADJACENT[prev_key]:
            run_len += 1
        else:
            run_start, run_len = i, 1
        prev_key = key
        if run_len == max_len:
            # Cap reached: stop immediately, report the first max_len
            # characters of this run and ignore the rest of it.
            return text[run_start:run_start + max_len]
        if run_len > best_len:
            best_start, best_len = run_start, run_len
    if best_len >= min_len:
        return text[best_start:best_start + best_len]
    return None


# ---------------------------------------------------------------------------
# Input hygiene: strict UTF-8, binary-safe
# ---------------------------------------------------------------------------

def is_text_line(text, printable_only):
    """Second-stage check after successful UTF-8 decode.

    Rejects lines containing C0/C1 control characters or DEL (classic
    malware / obfuscation markers in supposedly textual dumps). Tab is
    tolerated by default; with --printable-only, only printable ASCII
    survives.
    """
    for ch in text:
        o = ord(ch)
        if o == 0x7F or o < 0x20 and o != 0x09 or 0x80 <= o <= 0x9F:
            return False
        if printable_only and (o < 0x20 or o > 0x7E):
            return False
    return True


def decode_line(raw, printable_only):
    """Return cleaned text for a raw byte line, or None if it is junk.

    strict UTF-8 -> reject UnicodeDecodeError; reject control chars.
    """
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not is_text_line(text, printable_only):
        return None
    return text.rstrip("\t ")


def open_input(path):
    """Return a binary line iterator and a close callable."""
    if path:
        f = open(path, "rb")
        return f, f.close
    buf = sys.stdin.buffer
    return buf, (lambda: None)


def read_blocks(binary_iter, block_size, printable_only, stats):
    """Yield [text, ...] blocks, dropping non-UTF-8/junk lines."""
    first = True
    while True:
        block = []
        dropped = 0
        for raw in islice(binary_iter, block_size):
            if first:
                first = False
                if raw.startswith(BOM):        # strip UTF-8 BOM
                    raw = raw[len(BOM):]
            raw = raw.rstrip(b"\r\n")          # newline bytes are ASCII, safe
            text = decode_line(raw, printable_only)
            if text is None:
                dropped += 1
                continue
            block.append(text)
        stats["dropped"] += dropped
        if not block and dropped == 0:
            return
        if block:
            yield block


# ---------------------------------------------------------------------------
# Worker / plumbing
# ---------------------------------------------------------------------------

def scan_block(args):
    """Scan one block of lines. Runs in a child process.

    Two-stage: regex locates candidate runs (C speed), then the
    per-character walk check runs only inside those runs, honouring
    the --min/--max walk-length bounds.

    Returns (n_lines, walks_counter, hits):
      walks_counter : Counter walk -> occurrences in this block
                      (always returned; all the ranked mode needs)
      hits          : list of (walk, full_line) pairs, populated only
                      when the caller streams per-hit output; empty
                      otherwise to keep IPC payload minimal.
    """
    lines, min_len, max_len, need_lines = args
    cand = candidate_regex(min_len)
    walks = Counter()
    hits = []
    for line in lines:
        if len(line) < min_len:
            continue
        for m in cand.finditer(line):
            walk = longest_walk_in(m.group(), min_len, max_len)
            if walk is not None:
                walks[walk] += 1
                if need_lines:
                    hits.append((walk, line))
    return len(lines), walks, hits


class RankedStore:
    """Counts walk patterns, capped at max_rank distinct entries.

    Merges worker Counters directly (string -> total count). Output is
    bare pattern strings or, with counts=True, "count<TAB>walk" lines,
    sorted by frequency, highest first.
    """

    def __init__(self, max_rank, counts=False):
        self.max_rank = max_rank
        self.counts = counts
        self.counter = Counter()
        self._prune_at = max_rank * 2   # amortize pruning cost

    def update(self, walks):
        """Merge a worker's walk Counter into the aggregate."""
        self.counter.update(walks)
        if len(self.counter) > self._prune_at:
            self._prune()

    def _prune(self):
        """Keep only the max_rank most frequent patterns."""
        self.counter = Counter(dict(self.counter.most_common(self.max_rank)))

    def emit(self, stream):
        """Print patterns sorted by count, highest first, one per line."""
        for walk, count in self.counter.most_common(self.max_rank):
            if self.counts:
                stream.write(f"{count}\t{walk}\n")
            else:
                stream.write(f"{walk}\n")


class StreamEmitter:
    """Print hits immediately, in input order (default mode).

    Receives (walk, full_line) pairs from the workers. Maintains only
    a bounded stats counter (for the 'top walks' line); distinct-walk
    stats are therefore approximate in this mode.
    """

    STATS_CAP = 32768

    def __init__(self, full_line):
        self.full_line = full_line
        self.counter = Counter()

    def update(self, hits):
        """hits: iterable of (walk, full_line) pairs."""
        for walk, line in hits:
            self.counter[walk] += 1
            OUT.write(f"{line}\n" if self.full_line else f"{walk}\n")
        OUT.flush()
        if len(self.counter) > self.STATS_CAP * 2:
            self.counter = Counter(
                dict(self.counter.most_common(self.STATS_CAP)))

    def emit(self, stream):
        pass


def main():
    ap = argparse.ArgumentParser(
        description="Detect keyboard walk patterns in lines from a file or stdin.")
    ap.add_argument("-f", "--file", metavar="PATH",
                    help="input file (default: stdin)")
    ap.add_argument("-c", "--cores", type=int, default=os.cpu_count() or 1,
                    metavar="N", help="worker processes (default: all cores)")
    ap.add_argument("--min", type=int, default=4, metavar="LEN",
                    help="minimum walk length (default: 4)")
    ap.add_argument("--max", type=int, default=0, metavar="LEN",
                    help="maximum walk length: stop searching a run once a "
                         "walk of this length is found (0 = no limit). "
                         "E.g. --min 3 --max 3 ranks 3-key walks")
    ap.add_argument("--full", action="store_true",
                    help="print the full line instead of only the walk pattern "
                         "(ignored in ranked mode)")
    ap.add_argument("-r", "--rank", type=int, default=0, metavar="N",
                    help="ranked mode: store at most N distinct walks and print "
                         "them sorted by frequency, highest first (0 = off)")
    ap.add_argument("--counts", action="store_true",
                    help="in ranked mode, print 'count<TAB>walk' instead of "
                         "bare walk patterns")
    ap.add_argument("-b", "--block-size", type=int, default=4096, metavar="N",
                    help="lines per work block (default: 4096; use 65536+ "
                         "for multi-billion-line files)")
    ap.add_argument("--printable-only", action="store_true",
                    help="additionally drop lines containing anything outside "
                         "printable ASCII (strictest hygiene)")
    args = ap.parse_args()

    # Normalise the max argument: 0 means "unbounded" internally;
    # we express that as a sentinel larger than any real walk.
    if args.max and args.max < args.min:
        ap.error("--max must be >= --min")

    try:
        binary_iter, close_input = open_input(args.file)
    except OSError as e:
        ap.error(f"cannot open {args.file}: {e}")

    start_time = time.monotonic()
    last_report = start_time
    workers = max(1, args.cores)
    max_pending = workers * 4          # bound memory on huge inputs
    total_lines = 0
    hit_count = 0
    stats = {"dropped": 0}
    ranked = args.rank > 0

    # Workers only ship per-hit (walk, line) pairs when streaming mode
    # actually prints them; ranked mode ships just the Counter.
    need_lines = not ranked

    if ranked:
        store = RankedStore(args.rank, counts=args.counts)
    else:
        store = StreamEmitter(args.full)

    # ------------------------------------------------------------------
    # Main loop protocol
    # ------------------------------------------------------------------
    # 1) READ    : the reader yields blocks of validated UTF-8 text
    #              (invalid/binary lines are counted and dropped).
    # 2) SUBMIT  : each block is handed to the process pool as one
    #              unit of work; at most max_pending futures are in
    #              flight, which bounds memory regardless of input size.
    # 3) THROTTLE: once max_pending is reached, block submission until
    #              the OLDEST result is harvested (first-in, first-out),
    #              so both the queue and the workers stay saturated but
    #              never grow unboundedly.
    # 4) CONSUME : harvested results merge into the store — ranked
    #              mode: the block's walk Counter (string -> count);
    #              streaming mode: (walk, line) pairs printed at once.
    #              Stats totals are updated either way.
    # 5) PROGRESS: every 30 s, print lines/s, hits and elapsed time to
    #              stderr; forced once more when the input is exhausted.
    # 6) FINISH  : drain any remaining in-flight results (step 4),
    #              then emit the ranked table (ranked mode) and the
    #              final statistics block.
    # ------------------------------------------------------------------

    def consume(result):
        # Step 4) CONSUME: merge one finished block into the store.
        # Each mode takes only the payload it needs — no intermediate
        # tuples, so store keys stay plain walk strings.
        nonlocal total_lines, hit_count
        n, walks, hits = result
        total_lines += n
        hit_count += sum(walks.values())
        if ranked:
            store.update(walks)
        else:
            store.update(hits)

    def report(force=False):
        # Step 5) PROGRESS: periodic status line on stderr.
        nonlocal last_report
        now = time.monotonic()
        if force or now - last_report >= 30.0:
            last_report = now
            elapsed = now - start_time
            rate = total_lines / elapsed if elapsed > 0 else 0.0
            print(f"[progress] {total_lines:,} lines, {hit_count:,} hits, "
                  f"{rate:,.0f} lines/s, {elapsed:.0f}s elapsed",
                  file=sys.stderr)

    try:
        with ProcessPoolExecutor(max_workers=workers) as pool:
            futures = deque()
            # Step 1) + 2) + 3): read blocks, submit, throttle.
            for blk in read_blocks(binary_iter, args.block_size,
                                   args.printable_only, stats):
                futures.append(pool.submit(scan_block,
                                           (blk, args.min, args.max,
                                            need_lines)))
                if len(futures) >= max_pending:
                    consume(futures.popleft().result())
                    report()
            # Step 6) FINISH (first half): drain remaining results.
            while futures:
                consume(futures.popleft().result())
                report()
            report(force=True)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        sys.exit(130)
    finally:
        close_input()

    # Step 6) FINISH (second half): final output and statistics.
    OUT.flush()
    store.emit(OUT)

    elapsed = time.monotonic() - start_time
    rate = total_lines / elapsed if elapsed > 0 else 0.0
    top = ", ".join(f"{w!r} x{n}"
                    for w, n in store.counter.most_common(5))
    mode = f"ranked (top {args.rank})" if ranked else "streaming"
    if args.max:
        mode += f", walk length {args.min}-{args.max}"
    print(f"[stats] mode          : {mode}", file=sys.stderr)
    print(f"[stats] lines scanned : {total_lines}", file=sys.stderr)
    print(f"[stats] dropped lines : {stats['dropped']} "
          f"(invalid UTF-8 or control chars)", file=sys.stderr)
    print(f"[stats] hits found    : {hit_count}", file=sys.stderr)
    if total_lines:
        print(f"[stats] hit rate      : {100.0 * hit_count / total_lines:.2f}%",
              file=sys.stderr)
    print(f"[stats] distinct walks: {len(store.counter)}"
          + ("" if ranked else " (approx., capped)"), file=sys.stderr)
    if top:
        print(f"[stats] top walks     : {top}", file=sys.stderr)
    print(f"[stats] elapsed       : {elapsed:.2f}s ({rate:,.0f} lines/s)",
          file=sys.stderr)


if __name__ == "__main__":
    main()
