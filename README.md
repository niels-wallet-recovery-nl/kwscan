# kwscan

Fast, multithreaded **keyboard walk pattern detector**. Scans lines from an input file or
stdin, extracts QWERTY walk patterns (`qwerty`, `1qaz2wsx`, `!@#$%`, ...),
ranks them by frequency, and outputs clean, count-prefixed or bare patterns. The output without count is ready to be used as hashcat wordlists, or to be modified as rule material.

Built for **OpSec auditing and password recovery**: find out which keyboard
patterns dominate a leaked or collected corpus, then defend against or recover
from them.

## Features

- Multi-core scanning (process pool, bounded memory — flat RAM even on
  multi-billion-line inputs)
- Two-stage detection: regex prefilter + per-character adjacency check (fast)
- Bounded walk length: `--min` / `--max` (e.g. rank all 3-key walks only)
- Ranked mode: top-N patterns sorted by frequency, `count<TAB>walk` or bare
- Streaming mode: print hits (pattern or full line) as they are found
- Strict UTF-8 input hygiene: invalid/binary/control-char lines are counted
  and dropped, never processed
- Byte-clean UTF-8 output, Unix line endings, statistics on stderr
- Pure Python, no dependencies (3.9+)

## Install

Clone the repository; there is nothing to build or install and no dependencies:

```
git clone [[<repo-url>](https://github.com/niels-wallet-recovery-nl/kwscan)](https://github.com/niels-wallet-recovery-nl/kwscan)
cd kwscan
```

Requires Python 3.9+.

## Usage

Scan a file with 16 cores and rank the top 10,000 walks with counts:

```
python kwscan.py -f passwords.txt -c 16 -r 10000 --counts > ranked.tsv
```

Detect 3-key walks only:

```
python kwscan.py -f passwords.txt -c 16 -r 10000 --counts --min 3 --max 3
```

Scan stdin, print every hit line (streaming mode):

```
cat wordlist.txt | python kwscan.py --full -c 8
```

Useful flags: `-r N` (ranked mode, max patterns kept), `--counts`
(`count<TAB>walk` output), `--min/--max` (walk length bounds), `-b N`
(block size — increase to 65536+ for very large files), `--printable-only`
(strictest input hygiene), `--full` (print full lines in streaming mode).

Run `python kwscan.py --help` for the full list.

### Extract top N bare patterns from a ranked file

Instead of running the tool yourself, you can also use the output generated from the Breach password database. Drop the leading count and tab with `sed`:

```
sed -E 's/^[0-9]+\t//' breach_count_walk.txt | head -n 1000 > breach_walk_1000.txt
```
On Windows \t is not recognized properly by SED, instead use
```
 cut -f2 breach_count_walk.txt | head -n 1000 > breach_walk_1000.txt
```

## Output

Ranked mode with `--counts`:

```
48322854	123
5259425	121
4085695	qwe
3426858	der
3275967	987
2534546	pol
2334074	ert
2305259	989
2295314	dre
2251118	090
2176480	red
2113230	asd
2072008	fre
2051176	ere
1920372	ser
1849382	321
1846554	ase
1804006	212
1794348	789
1736577	wer
1733933	olo
1685115	oki
1670946	tre
1665631	456
1643574	res
1586087	asa
1412647	098
1361630	lol
1335712	des
1262983	890
```

Without `--counts`, only the bare patterns, one per line.

Statistics and 30-second progress lines go to **stderr**; stdout stays a clean
wordlist you can pipe straight into other tools.



## Statistics

| Database            | Breach (\~1 billion)  | OpSec 10 million           |
| ------------------- | --------------------- | -------------------------- |
| All                 | \~ 1billion    (100%) | 1 million           (100%) |
| keywalk 3 or longer | 196 million (19.6%)   | 1.6 million       (16.0%)  |
| keywalk 4 or longer | 62 million   (6.21%)  | 39 thousand   (3.97%)      |
| unique patterns     | 317642                | 11949                      |

## License

Apache License 2.0.

Please use this tool and any wordlists or keywalk files responsibly and for legitimate OpSec and recovery purposes only.
