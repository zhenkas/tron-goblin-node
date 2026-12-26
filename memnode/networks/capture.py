#!/usr/bin/env python3
"""A live network's parameters as its public node answers them now, written to
<network>.json beside this file: what a chain of memnode is made with
(`memnode::Network`). Run by hand when the snapshot is to be renewed; the tests
read the file alone and ask no network.

    python3 capture.py mainnet|nile

Kept: the rows of getchainparameters as they were, the network's totals of
getaccountresource, and between which two blocks they were asked. Behind a
public address stand nodes of more than one version, and a newer one names
parameters an older does not know: they are asked ASKS times, the fullest
answer is kept, and every other must say the same of what it names. No
account, contract or service of the network is kept: the totals are asked for
the zero address.
"""
import datetime
import json
import pathlib
import sys
import time
import urllib.request

ASKS = 12

NODES = {'mainnet': 'https://api.trongrid.io', 'nile': 'https://nile.trongrid.io'}
ZERO = '41' + '00' * 20
TOTALS = ('TotalNetLimit', 'TotalNetWeight', 'TotalEnergyLimit', 'TotalEnergyWeight')


def main(network):
    node = NODES[network]

    def ask(path, body):
        request = urllib.request.Request(node + path, json.dumps(body).encode(), {'Content-Type': 'application/json', 'User-Agent': 'curl/8'})
        with urllib.request.urlopen(request, timeout=30) as answer:
            return json.load(answer)

    def utc(ms):
        return datetime.datetime.fromtimestamp(ms / 1000, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

    def head():
        block = ask('/wallet/getnowblock', {})
        raw = block['block_header']['raw_data']
        return {'number': raw['number'], 'id': block['blockID'], 'time': utc(raw['timestamp'])}

    first = head()
    answers = []
    for _ in range(ASKS):
        answers.append(ask('/wallet/getchainparameters', {})['chainParameter'])
        time.sleep(1)
    said = ask('/wallet/getaccountresource', {'address': ZERO, 'visible': False})
    last = head()
    rows = max(answers, key=len)
    for answer in answers:
        if len({row['key'] for row in answer}) != len(answer):
            sys.exit('a parameter is named twice')
        if any(row not in rows for row in answer):
            sys.exit('two nodes say different things: run it again')
    if last['number'] < first['number']:
        sys.exit('the last block is before the first: run it again')
    lines = [
        '"network": ' + json.dumps(network),
        '"source": ' + json.dumps({'node': node, 'calls': ['/wallet/getchainparameters', '/wallet/getaccountresource']}),
        '"asked": ' + json.dumps(utc(datetime.datetime.now(datetime.timezone.utc).timestamp() * 1000)),
        '"rows_in_each_answer": ' + json.dumps([len(answer) for answer in answers]),
        '"first_block": ' + json.dumps(first),
        '"last_block": ' + json.dumps(last),
        '"totals": ' + json.dumps({name: said[name] for name in TOTALS}),
        '"chainParameter": [\n    ' + ',\n    '.join(json.dumps(row) for row in rows) + '\n  ]',
    ]
    file = pathlib.Path(__file__).resolve().parent / f'{network}.json'
    file.write_text('{\n  ' + ',\n  '.join(lines) + '\n}\n')
    print(file, len(rows), first, last)


if __name__ == '__main__':
    if len(sys.argv) != 2 or sys.argv[1] not in NODES:
        sys.exit(__doc__)
    main(sys.argv[1])
