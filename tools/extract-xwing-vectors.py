#!/usr/bin/env python3
"""Extract the Appendix C test vectors of draft-connolly-cfrg-xwing-kem (text form) as JSON.

Usage: python3 -I tools/extract-xwing-vectors.py draft-connolly-cfrg-xwing-kem-11.txt > xwing-draft-11.json
"""
import sys, json, re
lines = open(sys.argv[1]).read().split('\n')
start = next(i for i,l in enumerate(lines) if l.startswith('Appendix C.'))
end = next(i for i,l in enumerate(lines) if l.startswith('Appendix D.'))
vecs=[]; cur=None; key=None
for l in lines[start+2:end]:
    if l.startswith('Connolly, et al.') or l.startswith('Internet-Draft') or '\f' in l: continue
    m = re.match(r'^(seed|sk|pk|eseed|ct|ss)\s*([0-9a-f]*)\s*$', l)
    if m:
        key=m.group(1)
        if key=='seed':
            cur={}; vecs.append(cur)
        cur[key]=m.group(2); continue
    s=l.strip()
    if re.fullmatch(r'[0-9a-f]+', s or 'x') and key: cur[key]+=s
    elif s: key=None
print(json.dumps(vecs, indent=1))
