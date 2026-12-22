# 1Click device check

Use an unfunded disposable KeepKey with the unsigned full 7.17.0 image.
From the firmware checkout, use a Python environment with python-keepkey,
protobuf 3.20.3, pycryptodome, eth-utils and libusb1.

```sh
python3 -I -B scripts/near_1click/device_test.py "$IMAGE"
python3 -I -B scripts/near_1click/device_test.py "$IMAGE" --from ETH --to ZEC
python3 -I -B scripts/near_1click/device_test.py "$IMAGE" --from BTC --to SOL
```

With no route the script checks the image hash, revision and capability 38
only. Signing trials also require capability 39. See `--help` for routes.
A live trial shares both displayed addresses
with 1Click after confirmation. Never fund the quote. Compare the payout,
refund, deposit address and actual signing details on the device. Stop if a
screen is missing or wrong. The script uses dummy transaction state, discards
any signature and has no broadcast step. UTXO sources and USDT-on-TON stop
after order review.

Wire 1714 preloads one authenticated order. Its review shows the deposit
first, then the payout and refund. The deposit mark verifies the recipient on
its network. The send amount on that page is the quote amount.

With capability 39, the device compares the payment when it can identify
the asset and amount. An exact match normally replaces the signer's output
page with the verified deposit. Shielded Zcash keeps its amount, full
recipient and memo review as well. For transparent Zcash, TEX and t1
representations of the same key count as the same destination.
A different comparable amount or asset, a second
payment to the deposit in the same request, or an unaccepted spelling of the
deposit triggers NEAR 1CLICK REFUSED.

If the device lacks the order's token key, a token payment to the deposit
can show both the quote and the ordinary payment review. Check the actual
asset and amount on the payment pages. An unchecked SPL transfer names no
mint and gets only the ordinary review. Check fees independently. The device
has no trusted UTC clock. Clients must check freshness and unfunded status
again immediately before signing.
