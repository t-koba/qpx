from lib.startup_layout import executed, summarize


dump = '''ob=/other/qpxd
0x30000 0 5
ob=/bin/qpxd
0x1000 1 8
0x1000 1 2
0x1008 1 1
cob=/lib/helper
calls=1 0x10 2
0x40000 1 10
0x50000 2 0
0x2000 2 1
0x10000 3 1
totals: 18
'''
symbols = '''1000 10 T entry
1000 10 T alias
1008 10 t overlap
2000 8 W weak
10000 20 D data
'''
pcs = executed(dump.splitlines(), '/bin/qpxd')
assert summarize(pcs, symbols.splitlines()) == {
    'executed_addresses': 4,
    'symbolized_addresses': 3,
    'page_4k_bytes': 12288,
    'window_64k_bytes': 131072,
    'touched_text_bytes': 32,
}
