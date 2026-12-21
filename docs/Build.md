Prerequisites
-------------

Install `protoc` and the Python protobuf package (`pip install protobuf==3.20.3`).

Install [nanopb-0.3.9.8](https://github.com/nanopb/nanopb/releases/tag/nanopb-0.3.9.8)
and add its `generator` directory to `PATH`. If building from source, run
`make` in `generator/proto` with `protoc` on `PATH`.

Use the same nanopb version as the [firmware builder](../Dockerfile) and
[emulator image](../scripts/emulator/Dockerfile). The emulator library CI
job uses a different generator and can produce different headers (GH #425).

Building the Emulator
---------------------

```sh
$ git clone https://github.com/keepkey/keepkey-firmware.git
$ cd keepkey-firmware
$ git submodule update --init --recursive
$ mkdir build
$ cd build
$ cmake -C ../cmake/caches/emulator.cmake .. \
    -DCMAKE_BUILD_TYPE=Debug \
    -DNANOPB_DIR=/path/to/your/nanopb \
    -DPROTOC_BINARY=/path/to/your/bin/protoc
$ make -j
```


Running the tests
-----------------

Run the tests from the same `build` directory.

```sh
$ make all test
```

Release products
----------------

The two release products are `full` and `bitcoin-only`. The default full build
includes Zcash shielded transactions (Orchard). `KK_ZCASH_PRIVACY` defaults
to `ON` and can be disabled for a custom build. `-DKK_BITCOIN_ONLY=ON` strips
non-Bitcoin coins and forces `KK_ZCASH_PRIVACY` off (`BITCOIN_ONLY=1`,
`ZCASH_PRIVACY=0`). There is no separate Zcash privacy release.
