"""Estimate qpxd startup text footprint from uncompressed Callgrind and nm -nS."""
from bisect import bisect_left
import json
from pathlib import Path
import re
import sys


def executed(dump, binary):
    pcs = set()
    selected = inclusive = False
    for line in dump:
        if line.startswith('ob='):
            selected = line[3:].rstrip('\n') == binary
        elif line.startswith('totals:') and pcs:
            return sorted(pcs)
        elif selected:
            if line.startswith('calls='):
                inclusive = True  # next cost belongs to the callee
            elif line.startswith('0x'):
                address, _, ir = line.split()
                if not inclusive and int(ir) > 0:
                    pcs.add(int(address, 16))
                inclusive = False
    raise ValueError('missing qpxd instruction costs or incomplete dump')


def summarize(pcs, symbols, order):
    seen = set()
    # Union touched intervals in address order, counting aliases only once.
    end = covered = text = 0
    for line in symbols:
        fields = line.split(None, 3)
        if len(fields) != 4 or fields[2] not in ('t', 'T', 'W'):
            continue
        start, size = (int(value, 16) for value in fields[:2])
        stop = start + size
        first = bisect_left(pcs, start)
        if first == len(pcs) or pcs[first] >= stop:
            continue
        # Distinct aliases can name the same interval. Keep raw linker names.
        name = fields[3].rstrip('\n')
        if name not in seen and re.fullmatch(r'[A-Za-z0-9_.$]+', name):
            seen.add(name)
            print(name, file=order)
        if stop > end:
            text += stop - max(start, end)
            covered += bisect_left(pcs, stop, first) - bisect_left(pcs, end, first)
            end = stop
    if not covered:
        raise ValueError('no executed addresses matched text symbols')
    return {
        'executed_addresses': len(pcs),
        'symbolized_addresses': covered,
        'page_4k_bytes': len({pc // 4096 for pc in pcs}) * 4096,
        'window_64k_bytes': len({pc // 65536 for pc in pcs}) * 65536,
        'touched_text_bytes': text,
    }


if __name__ == '__main__':
    with open(sys.argv[1], errors='surrogateescape') as dump:
        pcs = executed(dump, str(Path(sys.argv[2]).resolve()))
    with open(sys.argv[3], 'w', encoding='ascii') as order:
        print(json.dumps(summarize(pcs, sys.stdin, order)))
