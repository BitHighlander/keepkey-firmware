"""ERC-7730 calldata programs for the evm-tokens-simple group, compiled with
python-keepkey's compiler for the alpha interpreter (EXTENDED_CAPABILITIES).
These are the shapes the flat 0x05 schema cannot carry: a calldata token with
no signed symbol (Permit2), a dynamic bytes argument (Pro Pass voucher), the
ERC-4626 any-address entries, and Clanker's nested deployToken tuple."""
from keepkeylib import erc7730_compiler as C

ZERO = "0x" + "00" * 20
PERMIT2 = "0x000000000022d473030f116ddee9f6b43ac78ba3"
PRO_PASS = "0x568fcbade475c1f20ed9a5155814eeeadf9c69ef"
UINT160_MAX = "0x" + "ff" * 20
PERMIT2_CHAINS = (1, 10, 56, 137, 8453, 42161, 43114)
# chain -> the real ERC-4626 vault recorded as the deployment the ABI came from
# (the header contract itself is zero: the entry applies at any address).
VAULT_SEEDS = {1: "0xa3931d71877c0e7a3148cb7eb4463524fec27fbd",
               42161: "0x0b2b2b2076d95dda7817e785989fe353fe955ef9"}
CLANKER = {1: "0x6C8599779B03B00AAaE63C6378830919Abb75473",
           8453: "0xE85A59c628F7d27878ACeB4bf3b35733630083a9",
           42161: "0xEb9D2A726Edffc887a574dC7f46b3a3638E8E44f"}

PERMIT2_SIG = ("approve(address token,address spender,uint160 amount,"
               "uint48 expiration)")
PERMIT2_DESC = {"display": {"formats": {PERMIT2_SIG: {
    "intent": "Permit2 allowance", "fields": [
        {"path": "token", "label": "Token", "format": "addressName"},
        {"path": "spender", "label": "Spender", "format": "addressName"},
        {"path": "amount", "label": "Allowance", "format": "tokenAmount",
         "params": {"tokenPath": "token", "threshold": UINT160_MAX,
                    "message": "Unlimited"}},
        {"path": "expiration", "label": "Expires", "format": "date",
         "params": {"encoding": "timestamp"}}]}}}}

VOUCHER_SIG = "mintWithVoucher(address to,uint256 deadline,bytes signature)"
VOUCHER_DESC = {"display": {"formats": {VOUCHER_SIG: {
    "intent": "Mint a SwapsPro Pass with a voucher", "fields": [
        {"path": "to", "label": "Pass goes to", "format": "addressName"},
        {"path": "deadline", "label": "Voucher valid until", "format": "date",
         "params": {"encoding": "timestamp"}}]}}}}

VAULT_FORMATS = {
    "deposit(uint256 assets,address receiver)": ("6e553f65", "Vault deposit", [
        ("assets", "Assets in (raw units)", "raw"),
        ("receiver", "Shares go to", "addressName")]),
    "mint(uint256 shares,address receiver)": ("94bf804d", "Vault mint", [
        ("shares", "Shares out (raw units)", "raw"),
        ("receiver", "Shares go to", "addressName")]),
    "withdraw(uint256 assets,address receiver,address owner)": (
        "b460af94", "Vault withdraw", [
            ("assets", "Assets out (raw units)", "raw"),
            ("receiver", "Assets go to", "addressName"),
            ("owner", "Shares burned from", "addressName")]),
    "redeem(uint256 shares,address receiver,address owner)": (
        "ba087652", "Vault redeem", [
            ("shares", "Shares in (raw units)", "raw"),
            ("receiver", "Assets go to", "addressName"),
            ("owner", "Shares burned from", "addressName")]),
}

CLANKER_SIG = (
    "deployToken(((address tokenAdmin,string name,string symbol,bytes32 salt,"
    "string image,string metadata,string context,uint256 originatingChainId) "
    "tokenConfig,(address hook,address pairedToken,int24 tickIfToken0IsClanker,"
    "int24 tickSpacing,bytes poolData) poolConfig,(address locker,address[] "
    "rewardAdmins,address[] rewardRecipients,uint16[] rewardBps,int24[] "
    "tickLower,int24[] tickUpper,uint16[] positionBps,bytes lockerData) "
    "lockerConfig,(address mevModule,bytes mevModuleData) mevModuleConfig,"
    "(address extension,uint256 msgValue,uint16 extensionBps,bytes "
    "extensionData)[] extensionConfigs) deploymentConfig)")
CLANKER_DESC = {"display": {"formats": {CLANKER_SIG: {
    "intent": "Launch a Clanker token", "fields": [
        {"path": "deploymentConfig.tokenConfig.name", "label": "Token name",
         "format": "raw"},
        {"path": "deploymentConfig.tokenConfig.symbol", "label": "Symbol",
         "format": "raw"},
        {"path": "deploymentConfig.tokenConfig.tokenAdmin",
         "label": "Token admin", "format": "addressName"},
        {"path": "deploymentConfig.poolConfig.pairedToken",
         "label": "Paired token", "format": "addressName"},
        {"path": "deploymentConfig.tokenConfig.image", "label": "Image",
         "format": "raw"},
        {"path": "deploymentConfig.poolConfig.hook", "label": "Pool hook",
         "format": "addressName"},
        {"path": "deploymentConfig.poolConfig.tickIfToken0IsClanker",
         "label": "Starting tick", "format": "raw"},
        {"path": "deploymentConfig.poolConfig.tickSpacing",
         "label": "Tick spacing", "format": "raw"},
        {"path": "deploymentConfig.poolConfig.poolData",
         "label": "Pool data", "format": "raw"},
        {"path": "deploymentConfig.lockerConfig.locker",
         "label": "Liquidity locker", "format": "addressName"},
        {"path": "deploymentConfig.mevModuleConfig.mevModule",
         "label": "MEV module", "format": "addressName"},
        {"path": "deploymentConfig.lockerConfig.rewardAdmins.[]",
         "label": "Fee admin", "format": "addressName"},
        {"path": "deploymentConfig.lockerConfig.rewardRecipients.[]",
         "label": "Fee recipient", "format": "addressName"},
        {"path": "deploymentConfig.lockerConfig.rewardBps.[]",
         "label": "Fee share (bps)", "format": "raw"},
        {"path": "deploymentConfig.lockerConfig.tickLower.[]",
         "label": "Position lower tick", "format": "raw"},
        {"path": "deploymentConfig.lockerConfig.tickUpper.[]",
         "label": "Position upper tick", "format": "raw"},
        {"path": "deploymentConfig.lockerConfig.positionBps.[]",
         "label": "Position share (bps)", "format": "raw"},
        {"path": "deploymentConfig.extensionConfigs.[].extension",
         "label": "Extension", "format": "addressName"},
        {"path": "deploymentConfig.extensionConfigs.[].msgValue",
         "label": "Extension ETH (wei)", "format": "raw"},
        {"path": "@.value", "label": "ETH sent", "format": "amount"}]}}}}


def _fmt(sig, desc, chain, address, **kw):
    return C.compile_calldata(desc, sig, chain, address,
                              capabilities=C.EXTENDED_CAPABILITIES, **kw)


def programs():
    """[{id, rows, chain, contract, selector, program}] in a stable order."""
    out = []
    for chain in PERMIT2_CHAINS:
        out.append(dict(id="permit2-approve-%d" % chain, rows=[71, 78, 138],
                        chain=chain, contract=PERMIT2, selector="87517c45",
                        program=_fmt(PERMIT2_SIG, PERMIT2_DESC, chain, PERMIT2)))
    out.append(dict(id="propass-mintwithvoucher", rows=[20], chain=8453,
                    contract=PRO_PASS, selector="9d252a89",
                    program=_fmt(VOUCHER_SIG, VOUCHER_DESC, 8453, PRO_PASS)))
    for chain, seed in VAULT_SEEDS.items():
        for sig, (selector, intent, fields) in VAULT_FORMATS.items():
            desc = {"display": {"formats": {sig: {"intent": intent, "fields": [
                {"path": p, "label": l, "format": f} for p, l, f in fields]}}}}
            out.append(dict(id="erc4626-%s-%d" % (selector, chain),
                            rows=[109, 110], chain=chain, contract=ZERO,
                            selector=selector, any_address=True,
                            program=_fmt(sig, desc, chain, seed,
                                         any_address=True)))
    return out


def clanker_programs():
    return [dict(id="clanker-deploytoken-%d" % chain, rows=[84], chain=chain,
                 contract=addr, selector="df40224a",
                 program=_fmt(CLANKER_SIG, CLANKER_DESC, chain, addr))
            for chain, addr in CLANKER.items()]
