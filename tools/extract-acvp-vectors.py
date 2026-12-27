#!/usr/bin/env python3
"""Trim NIST ACVP-Server vector files to one parameter set, with prompt and answers merged.

Usage, with DIR a vector set of https://github.com/usnistgov/ACVP-Server
(gen-val/json-files/<name>/, holding internalProjection.json, prompt.json and
expectedResults.json):
    python3 -I tools/extract-acvp-vectors.py DIR ML-KEM-1024 > ml-kem-1024-....json
    python3 -I tools/extract-acvp-vectors.py DIR ML-DSA-87 --where preHash=pure,none \
        --where keyFormat=seed --drop sk > ml-dsa-87-....json

The source is internalProjection.json: NIST's own merge of the questions (prompt.json) and the
answers (expectedResults.json), which adds the reason of each negative case. Test groups of
other parameter sets are left out; --where KEY=V1[,V2...] also leaves out groups whose KEY has
another value (a group without KEY is kept); --drop KEY leaves a field out of every test. No
value is changed. Before writing, every value of every kept test that also occurs in prompt.json
or expectedResults.json is compared with it; a difference is an error.
"""
import argparse
import json
import os
import sys

parser = argparse.ArgumentParser()
parser.add_argument('dir')
parser.add_argument('parameter_set')
parser.add_argument('--where', action='append', default=[])
parser.add_argument('--drop', action='append', default=[])
args = parser.parse_args()


def load(name):
    with open(os.path.join(args.dir, name + '.json'), encoding='utf-8') as f:
        return json.load(f)


def text(value):
    return str(value).lower()


where = [(w.split('=', 1)[0], w.split('=', 1)[1].split(',')) for w in args.where]
source = load('internalProjection')
published = {}
for name in ('prompt', 'expectedResults'):
    for group in load(name)['testGroups']:
        for test in group['tests']:
            published.setdefault((group['tgId'], test['tcId']), []).append((name, test))

groups, compared = [], 0
for group in source['testGroups']:
    if group['parameterSet'] != args.parameter_set:
        continue
    if any(key in group and text(group[key]) not in values for key, values in where):
        continue
    for test in group['tests']:
        parts = published[(group['tgId'], test['tcId'])]
        if [name for name, _ in parts] != ['prompt', 'expectedResults']:
            sys.exit(f"tcId {test['tcId']}: not in both prompt.json and expectedResults.json")
        for name, part in parts:
            for key, value in part.items():
                if key not in test or test[key] != value:
                    sys.exit(f"tcId {test['tcId']}: {key} differs from {name}.json")
                compared += 1
        for key in args.drop:
            test.pop(key, None)
    groups.append(group)
if not groups:
    sys.exit('no test group left')

out = {k: v for k, v in source.items() if k != 'testGroups'}
out['numberOfTests'] = sum(len(g['tests']) for g in groups)
out['testGroups'] = groups
print(json.dumps(out, indent=1))
print(f"{out['numberOfTests']} tests in {len(groups)} groups, {compared} values compared",
      file=sys.stderr)
