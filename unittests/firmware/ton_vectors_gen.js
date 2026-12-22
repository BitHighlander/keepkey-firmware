// Oracle: @ton/core 0.63.1, independently serializes WalletV4R2 transfers.
// From the firmware root, with clang-format 20.1.8 on PATH:
//   npm install --ignore-scripts --prefix /tmp/ton-oracle @ton/core@0.63.1
//   node unittests/firmware/ton_vectors_gen.js /tmp/ton-oracle/node_modules/@ton/core .
//   clang-format -i unittests/firmware/ton_vectors.h
const fs = require('fs');
const path = require('path');
const { Address, beginCell, internal, storeMessageRelaxed, comment } = require(process.argv[2]);
const root = process.argv[3];
const vectors = [];
for (const amount of [0n, 1000000000n, 18446744073709551615n])
  for (const n of [0, 70, 71, 72, 73, 74, 75, 120])
    for (const workchain of [0, -1])
      for (const bounce of [true, false]) {
        const address = new Address(workchain, Buffer.alloc(32, 170));
        const memo = 'A'.repeat(n), seqno = 17, expiry = 1900000000;
        const transfer = beginCell().store(storeMessageRelaxed(internal({
          to: address, value: amount, bounce, body: memo ? comment(memo) : undefined,
        }))).endCell();
        const wallet = beginCell().storeUint(698983191, 32).storeUint(expiry, 32)
          .storeUint(seqno, 32).storeUint(0, 8).storeUint(3, 8).storeRef(transfer).endCell();
        vectors.push({ address: address.toString({ bounceable: bounce, urlSafe: true }),
          amount: amount.toString(), seqno, expiry, bounce, memo, workchain, hash: wallet.hash().toString('hex') });
      }
const cpp = `/* TON v4R2 transfer vectors: {to_address, amount, seqno, expire_at, bounce,
 * memo, workchain, signing-cell hash}.
 *
 * The first block is alpha's, generated with pinned @ton/core 0.63.1. The
 * second block is from KeepKey Desktop's own builder (txbuilder/ton.ts
 * buildTonTransfer, @ton/core 0.63.1), with addresses derived by its
 * tonV4R2Address: amount-length edges, seqno 0 deploy expiry, bounce=false to
 * a bounceable address, masterchain, and the inline/reference comment edges. */
static const TonVector TON_VECTORS[] = {
` + vectors.map(v =>
  `{${JSON.stringify(v.address)}, UINT64_C(${v.amount}), ${v.seqno}, ${v.expiry}, ${v.bounce}, ${JSON.stringify(v.memo)}, ${v.workchain}, ${JSON.stringify(v.hash)}}`
).join(',\n') + ',\n#include "ton_desktop.inc"\n};\n';
fs.writeFileSync(path.join(root, 'unittests/firmware/ton_vectors.h'), cpp);
fs.writeFileSync(path.join(root, 'deps/python-keepkey/tests/ton_transfer_vectors.json'), JSON.stringify(vectors, null, 2) + '\n');
