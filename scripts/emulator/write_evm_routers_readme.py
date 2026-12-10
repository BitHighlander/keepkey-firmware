#!/usr/bin/env python3
"""Write definitions/README.md for the evm-routers drafts from the generators
and the on-chain check (definitions/verified.jsonl). usage: DIR"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "deps", "python-keepkey")]
import evm_routers_defs as flat  # noqa: E402
import evm_routers_programs as progs  # noqa: E402

D = sys.argv[1]
ver = [json.loads(l) for l in open(D + "/verified.jsonl")]
L = []
w = L.append
w("# evm-routers: UNSIGNED definition drafts (swaps.pro ledger rows 18, 65-68, 72, 79, 80, 133-151)\n")
w("Nothing in this directory is signed. Signing is the issuer's step (owner only); these files are inputs for it. The private issuer rig was not read or touched.\n")
w("## What is here\n")
w("- `erc7730/*.json`: %d ERC-7730 calldata definitions (descriptor as given to python-keepkey's compiler with EXTENDED_CAPABILITIES, header chain/contract/selector, compiled program size). Every one compiles for the alpha interpreter. `scripts/emulator/evm_routers_programs.py` in the firmware worktree is the source; `export_evm_routers_definitions.py` regenerates these files." % len(progs.compile_all()))
w("- `flat-0x07/*.json`: %d Universal Router decoder entries (flat version 0x07 bodies, hex). Source: `evm_routers_defs.py`." % len(flat.ROUTERS))
w("- `index.json`: row, chain, contract, selector, id for every draft.")
w("- `gauges-base.json`: the 8 Aerodrome gauges drafted (pool, gauge, stakingToken, rewardToken read on chain).")
w("- `verify_addresses.py` and `verified.jsonl`: the on-chain check below, rerunnable (read-only public RPC, no key).\n")
w("## How each address was checked on chain (MEASURED 2026-12-09)\n")
w("Every address below has non-empty deployed code, answers a read-only getter that only the real contract would answer (factory or wrapped-native address), and has a verified source at sourcify whose contract name matches. Output of `verify_addresses.py`, one row per address:\n")
w("| chain | address | contract (sourcify) | sourcify match id | code bytes | getter checks |")
w("|---|---|---|---|---|---|")
for r in ver:
    chk = ", ".join("0x%s -> %s" % (c['selector'], "ok" if c['ok'] else "MISMATCH") for c in r['calls']) or "code + sourcify only"
    w("| %d | `%s` | %s | %s | %s | %s |" % (r['chain'], r['address'], r['sourcify_name'], r['sourcify_match'], r['code_bytes'], chk))
w("\nGetter meanings: `c45a0155` factory(), `ad5c4648` WETH() (V2 router), `4aa4a4fc` WETH9(), `3fc8cef3` weth() (Aerodrome Router), `fc0c546a` token() (veAERO). Expected values: Uniswap V2 factory 0x5C69bEe7...5aA6f, V3 factory 0x1F98431c...F984, Slipstream CLFactory 0x5e7BB104...809A, AERO 0x940181a9...8631, wrapped natives 0xC02aaA39... (Ethereum), 0x4200...0006 (Base), 0x82aF4944... (Arbitrum). The 0x AllowanceHolder has the same code size on both chains and verified source; it has no getter, so its identity rests on sourcify plus its use as the `to` of 0x quotes.\n")
w("Aerodrome gauges (row 150) are one contract per pool. For each: `Voter(0x16613524e02ad97eDfeF371bC883F2F5d6C480A5).gauges(pool)` returned the gauge, `gauge.stakingToken() == pool` and `gauge.rewardToken() == AERO`, all read on Base. See `gauges-base.json`. The firmware's any-address list (Safe and ERC-4626 selectors) was NOT widened for gauges: `deposit(uint256)` and `withdraw(uint256)` are also WETH's selectors, so an any-address gauge entry would put KeepKey's certified frame on any contract that happens to share them. Per-gauge entries are the safe form; the issuer adds a gauge by running the generator with its address.\n")
w("### Universal Router decoder entries (rows 134-136, 148, 72, 79)\n")
w("Each router's v4-periphery source files were compared file by file at sourcify with a deployment the firmware already decodes (every file under `v4-periphery/src` and the Dispatcher/UniversalRouter sources hashed): MEASURED identical for Polygon 0x1095...9223 and BNB Chain 0x1906...ae07 (UR 2.0, same as Base 0x6ff5...9b43), Polygon/BNB 0xDc26...7C9f and Avalanche 0x661E...F08d (UR 2.1.2, same as Base 0xd614...9c40), and Polygon/BNB/Avalanche 0x8B84...1E6b (UR 2.1.1, same as Ethereum 0x4c82...2cca). The Aerodrome router 0xcAF22ce3...7c67 was read from its verified source (Dispatcher.sol: the swap commands read an `isUni` word; V2 paths are token|stable|token hops, or packed addresses when isUni; Slipstream paths are token|tickSpacing|token). Real traffic writes the swap head with five words (the path starts where isUni would be), which the router reads as isUni = true; the firmware decoder accepts both forms.\n")
w("## Every draft (chain, contract, selector)\n")
w("| id | rows | chain | contract | selector | signature |")
w("|---|---|---|---|---|---|")
for p in progs.compile_all():
    c = "any address" if p['any_address'] else p['contract']
    w("| %s | %s | %d | `%s` | `0x%s` | `%s` |" % (p['id'], ",".join(map(str, p['rows'])), p['chain'], c, p['selector'], p['sig'].replace("|", "\\|")))
for i, c, r, t in flat.ROUTERS:
    sig = "execute(bytes,bytes[])" if i.endswith("-nd") else "execute(bytes,bytes[],uint256)"
    w("| %s | %s | %d | `0x%s` | `0x%s` | `%s` (flat 0x07, title %s) |" % (i, "148" if "aerodrome" in i else "134,135,136,72,79", c, r, flat.selector(i).hex(), sig, t))
w("\n## Row-by-row notes\n")
w("""- Row 133 (ERC-20 approve to router / Permit2 / position manager / gauge): already covered by the signed catalog's generic approve entries and the tokens-simple group; nothing new is drafted here.
- Rows 134-136 (Universal Router execute) and 148 (Aerodrome Universal Router): flat 0x07 decoder entries above plus the firmware changes in this branch. An entry may name no token: every token not named by the entry or in the firmware table prints as raw units with a full-address screen ("Not identified by KeepKey").
- Rows 72, 79 (Zora sell: PERMIT2_TRANSFER_FROM + V4_SWAP through Zora hook pools): the decoder reads PERMIT2_TRANSFER_FROM; see the result for what is and is not replayed on real data.
- Row 139 (V2 Router02), 140 (V3 SwapRouter / SwapRouter02 single swaps), 67 (SwapRouter02 bare swaps), 146/147 (Aerodrome Router swaps / liquidity), 149 (Slipstream router and NPM), 142/143 (V3 position manager), 151 (veAERO), 18/80 (0x AllowanceHolder): ERC-7730 drafts above. Token amounts name their token from calldata (`tokenPath`), so firmware-listed tokens print their ticker and unlisted ones print raw units with the full token address, never a guessed symbol.
- Rows 65, 66, 68, 141 (SwapRouter02 `multicall`): drafts for the outer `multicall(uint256,bytes[])` / `multicall(bytes[])` and for every step (exactInputSingle, exactInput, unwrapWETH9, unwrapWETH9WithFee, sweepToken, sweepTokenWithFee, refundETH). The device shows every step as an inner action; a step with no definition fails the whole multicall closed.
- Rows 67 and 140 `exactInput`/`exactOutput` (packed V3 path): PARTIAL. The path is shown as hex bytes with raw amounts: the language has no slice step (measured: the compiler refuses `[a:b]`).
- Row 144 (V4 PositionManager `modifyLiquidities(bytes unlockData, uint256 deadline)`): NOT drafted. The action stream is a nested bytes decoder like the UR V4 one and needs firmware.
""")
open(D + "/README.md", "w").write("\n".join(L) + "\n")
