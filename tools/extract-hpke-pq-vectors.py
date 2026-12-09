#!/usr/bin/env python3
"""Extract one ciphersuite section of Appendix A of draft-ietf-hpke-pq (text form) as JSON.

Usage (A.6 = MLKEM1024-P384, HKDF-SHA384, AES-256-GCM, the suites 0x0002 and 0x0004):
    python3 -I tools/extract-hpke-pq-vectors.py draft-ietf-hpke-pq-05.txt A.6 > hpke-pq-05-a6.json

Hex values that wrap over several lines (and over page breaks) are joined. The result has
the setup fields, a list "encryptions" (sequence number, pt, aad, nonce, ct) and a list
"exports" (exporter_context, L, exported_value), all hex strings or integers.
"""
import json
import re
import sys

text, section = open(sys.argv[1]).read(), sys.argv[2]
lines = text.split('\n')
title = re.compile(r'^' + re.escape(section) + r'\.\s')
start = next(i for i, l in enumerate(lines) if title.match(l))
end = next(i for i, l in enumerate(lines[start + 1:], start + 1) if re.match(r'^A\.\d+\.\s', l))
out = {'section': lines[start].strip(), 'encryptions': [], 'exports': []}
cur, key = out, None
field = re.compile(r'^\s+([a-zA-Z_ ]+):\s*([0-9a-f]*)\s*$')
for l in lines[start + 1:end]:
    if l.startswith('Barnes & Connolly') or l.startswith('Internet-Draft') or '\f' in l:
        continue
    m = field.match(l)
    if m:
        key, value = m.group(1).strip().replace(' ', '_'), m.group(2)
        if key == 'sequence_number':
            cur = {}
            out['encryptions'].append(cur)
        elif key == 'exporter_context':
            cur = {}
            out['exports'].append(cur)
        cur[key] = value
        continue
    s = l.strip()
    if key and s and re.fullmatch(r'[0-9a-f]+', s):
        cur[key] += s
    elif s:
        key = None
for d in [out, *out['encryptions'], *out['exports']]:
    for k in ('mode', 'kem_id', 'kdf_id', 'aead_id', 'sequence_number', 'L'):
        if k in d:
            d[k] = int(d[k])
print(json.dumps(out, indent=1))
