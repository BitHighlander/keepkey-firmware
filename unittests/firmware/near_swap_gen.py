"""Share the unfunded production proofs with the emulator suite."""
import json
import sys

with open(sys.argv[1]) as f:
    orders = json.load(f)
with open(sys.argv[2], 'w') as f:
    for name, data in orders.items():
        projection = json.dumps(data['terms'], separators=(',', ':'), sort_keys=True)
        paths = [json.dumps(data[k]).replace('[', '{').replace(']', '}')
                 for k in ('payout', 'refund')]
        print('{"%s", R"(%s)", "%s", %s, %s},' %
              (name, projection, data['signature'], *paths), file=f)
