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
only. See `--help` for routes. A live trial shares both displayed addresses
with 1Click after confirmation. Never fund the quote. Compare the payout,
refund, deposit address and actual signing details on the device. Stop if a
screen is missing or wrong. The script uses dummy transaction state, discards
any signature and has no broadcast step. UTXO sources and USDT-on-TON stop
after order review.

Wire 1714 preloads one authenticated order. Its review shows the deposit
first, then the payout and refund. The deposit mark verifies the recipient on
its network. The send amount on that page is the quote amount. A payment of
exactly that amount of the order's asset to the deposit shows the deposit page
in place of the signer's own output page (capability 39), and another amount
or asset to the deposit, a second payment of it, or another spelling of the
deposit is refused with a NEAR 1CLICK REFUSED page. Check fees independently. The device has no trusted UTC
clock. Clients must check freshness and unfunded status.
