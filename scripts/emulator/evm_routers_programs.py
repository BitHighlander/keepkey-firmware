"""ERC-7730 calldata programs for the evm-routers group (swaps.pro ledger rows
18, 65-68, 79, 80, 139-151), compiled with python-keepkey's compiler for the
alpha interpreter (EXTENDED_CAPABILITIES). UNSIGNED drafts: the issuer signs
them, nobody here does. Chain / contract lists are in definitions/README.md.

Token amounts name their token with a tokenPath into the calldata, so the
device shows the firmware's own ticker and decimals when it lists the token and
raw units plus the token address when it does not (never a guessed symbol)."""
from keepkeylib import erc7730_compiler as C

ZERO = "0x" + "00" * 20
U160 = "0x" + "ff" * 20

V2_ROUTER = {1: "0x7a250d5630b4cf539739df2c5dacb4c659f2488d",
             8453: "0x4752ba5dbc23f44d87826276bf6fd6b1c372ad24"}
V3_ROUTER = {1: "0xe592427a0aece92de3edee1f18e0157c05861564",
             137: "0xe592427a0aece92de3edee1f18e0157c05861564",
             42161: "0xe592427a0aece92de3edee1f18e0157c05861564",
             10: "0xe592427a0aece92de3edee1f18e0157c05861564"}
ROUTER02 = {1: "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45",
            8453: "0x2626664c2603336e57b271c5c0b26f421741e481",
            42161: "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45"}
NPM = {1: "0xc36442b4a4522e871399cd717abdd847ab11fe88",
       8453: "0x03a520b32c04bf3beef7beb72e919cf822ed34f1",
       42161: "0xc36442b4a4522e871399cd717abdd847ab11fe88"}
AERO_ROUTER = {8453: "0xcf77a3ba9a5ca399b7c97c74d54e5b1beb874e43"}
SLIP_ROUTER = {8453: "0xbe6d8f0d05cc4be24d5167a3ef062215be6d18a5"}
SLIP_NPM = {8453: "0x827922686190790b37229fd06084350e74485b72"}
VEAERO = {8453: "0xebf418fe2512e7e6bd9b87a8f0f294acdc67e6b4"}
# VotingEscrow.voter() / .distributor() on chain, each pointing back (ve());
# ABIs from sourcify (full match).
VOTER = {8453: "0x16613524e02ad97edfef371bc883f2f5d6c480a5"}
REWARDS_DISTRIBUTOR = {8453: "0x227f65131a261548b057215bb1d5ab2997964c7d"}
# Aerodrome gauges on Base: Voter.gauges(pool), stakingToken() == pool and
# rewardToken() == AERO read on chain (definitions/gauges-base.json). A gauge
# is one contract per pool, so each is its own entry: the firmware's
# any-address list (Safe and ERC-4626 selectors) stays as it is.
GAUGES = ['0x519bbd1dd8c6a94c46080e24f316c14ee758c025', '0x96a24ab830d4ec8b1f6f04ceac104f1a3b211a01', '0x4f09bab2f0e15e2a078a227fe1537665f55b8360', '0xafdeba12b6a870d6639d043030b4b49f9c7c62bb', '0xedc76895e053a9bbac456b5a9c5b49144eee0080', '0x640e9ef68e1353112ff18826c4eda844e1dc5ed0', '0x36bda777ccbefe881ed729aff7f1f06779f4199a', '0x5134ac17783bed7d7450fed81c4678411b9b5935']
ALLOWANCE_HOLDER = {8453: "0x0000000000001ff3684f28c67538d4d072c22734",
                    1: "0x0000000000001ff3684f28c67538d4d072c22734"}


def sel(signature):
    from keepkeylib.signed_metadata import keccak256
    name, rest = signature.split("(", 1)
    types, depth, cur = [], 0, ""
    # canonical type list: strip parameter names
    body = rest[:rest.rindex(")")]
    out, depth, tok = [], 0, ""
    for ch in body:
        if ch == "(":
            depth += 1
        if ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(tok); tok = ""
        else:
            tok += ch
    out.append(tok)

    def canon(t):
        t = t.strip()
        if t.startswith("("):
            end, d = 0, 0
            for i, ch in enumerate(t):
                d += ch == "("
                d -= ch == ")"
                if d == 0:
                    end = i
                    break
            inner = t[1:end]
            parts, d, cur = [], 0, ""
            for ch in inner:
                d += ch == "("
                d -= ch == ")"
                if ch == "," and d == 0:
                    parts.append(cur); cur = ""
                else:
                    cur += ch
            parts.append(cur)
            tail = t[end + 1:].split(" ")[0]
            return "(" + ",".join(canon(p) for p in parts) + ")" + tail
        return t.split(" ")[0]
    return keccak256((name + "(" + ",".join(canon(t) for t in out) + ")").encode())[:4].hex()


def field(path, label, fmt="raw", **params):
    f = {"path": path, "label": label, "format": fmt}
    if params:
        f["params"] = params
    return f


def addr(path, label, **p):
    return field(path, label, "addressName", **p)


def tok(path, label, token_path, **p):
    return field(path, label, "tokenAmount", tokenPath=token_path, **p)


def date(path, label="Deadline"):
    return field(path, label, "date", encoding="timestamp")


# (id, rows, signature, intent, fields, {chain: contract}, payable value field)
def definitions():
    d = []

    def add(id_, rows, sig, intent, fields, where, any_address=False):
        d.append(dict(id=id_, rows=rows, sig=sig, intent=intent, fields=fields,
                      where=where, any_address=any_address))

    # ---- row 139: Uniswap V2 Router02 -----------------------------------
    for name, s_in, tail in (
            ("swapExactTokensForTokens",
             "uint256 amountIn,uint256 amountOutMin,address[] path,address to,uint256 deadline",
             "exact-in"),
            ("swapTokensForExactTokens",
             "uint256 amountOut,uint256 amountInMax,address[] path,address to,uint256 deadline",
             "exact-out"),
            ("swapExactTokensForETH",
             "uint256 amountIn,uint256 amountOutMin,address[] path,address to,uint256 deadline",
             "exact-in-eth"),
            ("swapTokensForExactETH",
             "uint256 amountOut,uint256 amountInMax,address[] path,address to,uint256 deadline",
             "exact-out-eth")):
        exact_out = tail.startswith("exact-out")
        to_eth = tail.endswith("eth")
        a_first, a_second = ("amountOut", "amountInMax") if exact_out else ("amountIn", "amountOutMin")
        fields = ([tok("amountOut", "Receive exactly", "path.[-1]") if not to_eth else field("amountOut", "Receive exactly (ETH, wei)"),
                   tok("amountInMax", "Spend at most", "path.[0]")] if exact_out else
                  [tok("amountIn", "Spend", "path.[0]"),
                   tok("amountOutMin", "Receive at least", "path.[-1]") if not to_eth else field("amountOutMin", "Receive at least (ETH, wei)")])
        fields += [addr("path.[0]", "Token you spend"), addr("path.[-1]", "Token you receive") if not to_eth else addr("path.[-1]", "Last token in path (wrapped ETH)"),
                   addr("to", "Recipient", recipient=True), date("deadline")]
        add("v2-" + name, [139], "%s(%s)" % (name, s_in), "Uniswap V2 swap, " + tail, fields, V2_ROUTER)
    for name, s_in, exact_out in (
            ("swapExactETHForTokens", "uint256 amountOutMin,address[] path,address to,uint256 deadline", False),
            ("swapETHForExactTokens", "uint256 amountOut,address[] path,address to,uint256 deadline", True)):
        fields = [field("@.value", "ETH you spend", "amount"),
                  tok("amountOut" if exact_out else "amountOutMin",
                      "Receive exactly" if exact_out else "Receive at least", "path.[-1]"),
                  addr("path.[-1]", "Token you receive"),
                  addr("to", "Recipient", recipient=True), date("deadline")]
        add("v2-" + name, [139], "%s(%s)" % (name, s_in), "Uniswap V2 swap, ETH in", fields, V2_ROUTER)

    # ---- rows 140, 67: V3 SwapRouter and SwapRouter02 single and path swaps -----------------
    single = ("address tokenIn,address tokenOut,uint24 fee,address recipient,%suint256 %s,uint256 %s,uint160 sqrtPriceLimitX96")
    for tag, deadline, where, rows in (("v3", "uint256 deadline,", V3_ROUTER, [140]),
                                       ("r02", "", ROUTER02, [140, 67])):
        dl = [date("params.deadline")] if deadline else []
        add(tag + "-exactInputSingle", rows, "exactInputSingle((%s) params)" % (single % (deadline, "amountIn", "amountOutMinimum")),
            "Uniswap V3 swap, exact in",
            [tok("params.amountIn", "Spend", "params.tokenIn"), tok("params.amountOutMinimum", "Receive at least", "params.tokenOut"),
             addr("params.tokenIn", "Token you spend"), addr("params.tokenOut", "Token you receive"),
             field("params.fee", "Pool fee (hundredths of a bip)"), addr("params.recipient", "Recipient", recipient=True)] + dl, where)
        add(tag + "-exactOutputSingle", rows, "exactOutputSingle((%s) params)" % (single % (deadline, "amountOut", "amountInMaximum")),
            "Uniswap V3 swap, exact out",
            [tok("params.amountOut", "Receive exactly", "params.tokenOut"), tok("params.amountInMaximum", "Spend at most", "params.tokenIn"),
             addr("params.tokenIn", "Token you spend"), addr("params.tokenOut", "Token you receive"),
             field("params.fee", "Pool fee (hundredths of a bip)"), addr("params.recipient", "Recipient", recipient=True)] + dl, where)
        path_args = "bytes path,address recipient,%suint256 amountIn,uint256 amountOutMinimum" % deadline
        # The packed path is read by the firmware (uniswapV3Path, alpha): every
        # token and fee, and each amount's token is an end of it.
        path_fields = [field("params.path", "Path (token, fee, token, ...)", "uniswapV3Path"),
                       tok("params.amountIn", "Spend", "params.path.[0:20]"),
                       tok("params.amountOutMinimum", "Receive at least", "params.path.[-20:]"),
                       addr("params.recipient", "Recipient", recipient=True)] + dl
        add(tag + "-exactInput", rows, "exactInput((%s) params)" % path_args, "Uniswap V3 swap along a path", path_fields, where)
        add(tag + "-exactOutput", rows, "exactOutput((%s) params)" % path_args.replace("amountIn,uint256 amountOutMinimum", "amountOut,uint256 amountInMaximum"),
            "Uniswap V3 swap along a path, exact out",
            [field("params.path", "Path, output token first (token, fee, token, ...)", "uniswapV3Path"),
             tok("params.amountOut", "Receive exactly", "params.path.[0:20]"),
             tok("params.amountInMaximum", "Spend at most", "params.path.[-20:]"),
             addr("params.recipient", "Recipient", recipient=True)] + dl, where)

    # ---- rows 65, 66, 68, 142: SwapRouter02 multicall and its steps ---------
    add("r02-multicall-deadline", [65, 66, 68, 141], "multicall(uint256 deadline,bytes[] data)", "Uniswap swap steps",
        [date("deadline"), field("data.[]", "Step", "calldata", calleePath="@.to", amountPath="@.value", spenderPath="@.from")], ROUTER02)
    add("r02-multicall", [65, 66, 68, 141], "multicall(bytes[] data)", "Uniswap swap steps",
        [field("data.[]", "Step", "calldata", calleePath="@.to", amountPath="@.value", spenderPath="@.from")], ROUTER02)
    add("r02-unwrapWETH9", [68], "unwrapWETH9(uint256 amountMinimum,address recipient)", "Unwrap WETH to ETH",
        [field("amountMinimum", "Receive at least (ETH, wei)", "amount"), addr("recipient", "Recipient", recipient=True)], ROUTER02)
    add("r02-unwrapWETH9WithFee", [66], "unwrapWETH9WithFee(uint256 amountMinimum,address recipient,uint256 feeBips,address feeRecipient)",
        "Unwrap WETH to ETH, with a fee",
        [field("amountMinimum", "Receive at least (ETH, wei)", "amount"), addr("recipient", "Recipient", recipient=True),
         field("feeBips", "Fee (hundredths of a percent)"), addr("feeRecipient", "Fee goes to")], ROUTER02)
    add("r02-sweepToken", [67, 141], "sweepToken(address token,uint256 amountMinimum,address recipient)", "Send the router's balance of a token",
        [addr("token", "Token"), tok("amountMinimum", "Receive at least", "token"), addr("recipient", "Recipient", recipient=True)], ROUTER02)
    add("r02-sweepTokenWithFee", [65], "sweepTokenWithFee(address token,uint256 amountMinimum,address recipient,uint256 feeBips,address feeRecipient)",
        "Send the router's balance of a token, with a fee",
        [addr("token", "Token"), tok("amountMinimum", "Receive at least", "token"), addr("recipient", "Recipient", recipient=True),
         field("feeBips", "Fee (hundredths of a percent)"), addr("feeRecipient", "Fee goes to")], ROUTER02)
    add("r02-refundETH", [141], "refundETH()", "Refund the router's ETH", [], ROUTER02)

    # ---- rows 142, 143: V3 NonfungiblePositionManager --------------------
    add("npm-mint", [142], "mint((address token0,address token1,uint24 fee,int24 tickLower,int24 tickUpper,uint256 amount0Desired,uint256 amount1Desired,uint256 amount0Min,uint256 amount1Min,address recipient,uint256 deadline) params)",
        "Uniswap V3 add liquidity (new position)",
        [addr("params.token0", "Token 0"), addr("params.token1", "Token 1"), field("params.fee", "Pool fee (hundredths of a bip)"),
         field("params.tickLower", "Lower tick"), field("params.tickUpper", "Upper tick"),
         tok("params.amount0Desired", "Deposit up to", "params.token0"), tok("params.amount1Desired", "Deposit up to", "params.token1"),
         tok("params.amount0Min", "At least", "params.token0"), tok("params.amount1Min", "At least", "params.token1"),
         addr("params.recipient", "Position NFT goes to", recipient=True), date("params.deadline")], NPM)
    add("npm-increaseLiquidity", [142], "increaseLiquidity((uint256 tokenId,uint256 amount0Desired,uint256 amount1Desired,uint256 amount0Min,uint256 amount1Min,uint256 deadline) params)",
        "Uniswap V3 add liquidity (existing position)",
        [field("params.tokenId", "Position (NFT id)"), field("params.amount0Desired", "Deposit up to token 0 (raw units)"),
         field("params.amount1Desired", "Deposit up to token 1 (raw units)"), field("params.amount0Min", "At least token 0 (raw units)"),
         field("params.amount1Min", "At least token 1 (raw units)"), date("params.deadline")], NPM)
    add("npm-decreaseLiquidity", [143], "decreaseLiquidity((uint256 tokenId,uint128 liquidity,uint256 amount0Min,uint256 amount1Min,uint256 deadline) params)",
        "Uniswap V3 remove liquidity",
        [field("params.tokenId", "Position (NFT id)"), field("params.liquidity", "Liquidity to remove"),
         field("params.amount0Min", "At least token 0 (raw units)"), field("params.amount1Min", "At least token 1 (raw units)"),
         date("params.deadline")], NPM)
    add("npm-collect", [143], "collect((uint256 tokenId,address recipient,uint128 amount0Max,uint128 amount1Max) params)",
        "Uniswap V3 collect fees and owed tokens",
        [field("params.tokenId", "Position (NFT id)"), addr("params.recipient", "Tokens go to", recipient=True),
         field("params.amount0Max", "Up to token 0 (raw units)"), field("params.amount1Max", "Up to token 1 (raw units)")], NPM)
    add("npm-burn", [143], "burn(uint256 tokenId)", "Uniswap V3 burn an empty position",
        [field("tokenId", "Position (NFT id)")], NPM)
    add("npm-multicall", [143], "multicall(bytes[] data)", "Uniswap V3 position steps",
        [field("data.[]", "Step", "calldata", calleePath="@.to", amountPath="@.value", spenderPath="@.from")], NPM)
    add("npm-unwrapWETH9", [143], "unwrapWETH9(uint256 amountMinimum,address recipient)", "Unwrap WETH to ETH",
        [field("amountMinimum", "Receive at least (ETH, wei)", "amount"), addr("recipient", "Recipient", recipient=True)], NPM)
    add("npm-sweepToken", [143], "sweepToken(address token,uint256 amountMinimum,address recipient)", "Send the manager's balance of a token",
        [addr("token", "Token"), tok("amountMinimum", "Receive at least", "token"), addr("recipient", "Recipient", recipient=True)], NPM)
    add("npm-refundETH", [143], "refundETH()", "Refund the manager's ETH", [], NPM)

    # ---- rows 146, 147: Aerodrome classic Router ------------------------
    route = "(address from,address to,bool stable,address factory)[] routes"
    for name, s_in, fields in (
            ("swapExactTokensForTokens", "uint256 amountIn,uint256 amountOutMin,%s,address to,uint256 deadline" % route,
             [tok("amountIn", "Spend", "routes.[0].from"), tok("amountOutMin", "Receive at least", "routes.[-1].to"),
              addr("routes.[0].from", "Token you spend"), addr("routes.[-1].to", "Token you receive")]),
            ("swapExactETHForTokens", "uint256 amountOutMin,%s,address to,uint256 deadline" % route,
             [field("@.value", "ETH you spend", "amount"), tok("amountOutMin", "Receive at least", "routes.[-1].to"),
              addr("routes.[-1].to", "Token you receive")]),
            ("swapExactTokensForETH", "uint256 amountIn,uint256 amountOutMin,%s,address to,uint256 deadline" % route,
             [tok("amountIn", "Spend", "routes.[0].from"), field("amountOutMin", "Receive at least (ETH, wei)", "amount"),
              addr("routes.[0].from", "Token you spend")])):
        add("aero-" + name, [146], "%s(%s)" % (name, s_in), "Aerodrome swap",
            fields + [field("routes.[].stable", "Pool is stable (per hop)"), addr("routes.[].factory", "Pool factory (per hop)"),
                      addr("to", "Recipient", recipient=True), date("deadline")], AERO_ROUTER)
    add("aero-addLiquidity", [147], "addLiquidity(address tokenA,address tokenB,bool stable,uint256 amountADesired,uint256 amountBDesired,uint256 amountAMin,uint256 amountBMin,address to,uint256 deadline)",
        "Aerodrome add liquidity",
        [addr("tokenA", "Token A"), addr("tokenB", "Token B"), field("stable", "Pool is stable"),
         tok("amountADesired", "Deposit up to", "tokenA"), tok("amountBDesired", "Deposit up to", "tokenB"),
         tok("amountAMin", "At least", "tokenA"), tok("amountBMin", "At least", "tokenB"),
         addr("to", "LP tokens go to", recipient=True), date("deadline")], AERO_ROUTER)
    add("aero-addLiquidityETH", [147], "addLiquidityETH(address token,bool stable,uint256 amountTokenDesired,uint256 amountTokenMin,uint256 amountETHMin,address to,uint256 deadline)",
        "Aerodrome add liquidity with ETH",
        [addr("token", "Token"), field("stable", "Pool is stable"), tok("amountTokenDesired", "Deposit up to", "token"),
         tok("amountTokenMin", "At least", "token"), field("@.value", "ETH you deposit", "amount"),
         field("amountETHMin", "At least ETH (wei)", "amount"), addr("to", "LP tokens go to", recipient=True), date("deadline")], AERO_ROUTER)
    add("aero-removeLiquidity", [147], "removeLiquidity(address tokenA,address tokenB,bool stable,uint256 liquidity,uint256 amountAMin,uint256 amountBMin,address to,uint256 deadline)",
        "Aerodrome remove liquidity",
        [addr("tokenA", "Token A"), addr("tokenB", "Token B"), field("stable", "Pool is stable"),
         field("liquidity", "LP tokens to burn (raw units)"), tok("amountAMin", "At least", "tokenA"), tok("amountBMin", "At least", "tokenB"),
         addr("to", "Tokens go to", recipient=True), date("deadline")], AERO_ROUTER)

    # ---- row 149: Slipstream router and NPM ----------------------------
    add("slip-exactInputSingle", [149], "exactInputSingle((address tokenIn,address tokenOut,int24 tickSpacing,address recipient,uint256 deadline,uint256 amountIn,uint256 amountOutMinimum,uint160 sqrtPriceLimitX96) params)",
        "Aerodrome Slipstream swap, exact in",
        [tok("params.amountIn", "Spend", "params.tokenIn"), tok("params.amountOutMinimum", "Receive at least", "params.tokenOut"),
         addr("params.tokenIn", "Token you spend"), addr("params.tokenOut", "Token you receive"), field("params.tickSpacing", "Tick spacing"),
         addr("params.recipient", "Recipient", recipient=True), date("params.deadline")], SLIP_ROUTER)
    add("slip-exactInput", [149], "exactInput((bytes path,address recipient,uint256 deadline,uint256 amountIn,uint256 amountOutMinimum) params)",
        "Aerodrome Slipstream swap along a path",
        [field("params.path", "Path (token, tick spacing, token, ...)", "uniswapV3Path"),
         tok("params.amountIn", "Spend", "params.path.[0:20]"),
         tok("params.amountOutMinimum", "Receive at least", "params.path.[-20:]"),
         addr("params.recipient", "Recipient", recipient=True), date("params.deadline")], SLIP_ROUTER)
    add("slip-mint", [149], "mint((address token0,address token1,int24 tickSpacing,int24 tickLower,int24 tickUpper,uint256 amount0Desired,uint256 amount1Desired,uint256 amount0Min,uint256 amount1Min,address recipient,uint256 deadline,uint160 sqrtPriceX96) params)",
        "Aerodrome Slipstream add liquidity (new position)",
        [addr("params.token0", "Token 0"), addr("params.token1", "Token 1"), field("params.tickSpacing", "Tick spacing"),
         field("params.tickLower", "Lower tick"), field("params.tickUpper", "Upper tick"),
         tok("params.amount0Desired", "Deposit up to", "params.token0"), tok("params.amount1Desired", "Deposit up to", "params.token1"),
         tok("params.amount0Min", "At least", "params.token0"), tok("params.amount1Min", "At least", "params.token1"),
         addr("params.recipient", "Position NFT goes to", recipient=True), date("params.deadline")], SLIP_NPM)

    # ---- row 150: gauges, one entry per gauge contract ----------------------
    add("gauge-deposit", [150], "deposit(uint256 amount)", "Aerodrome gauge: stake LP tokens",
        [field("amount", "LP tokens (raw units)")], {8453: GAUGES})
    add("gauge-withdraw", [150], "withdraw(uint256 amount)", "Aerodrome gauge: unstake LP tokens",
        [field("amount", "LP tokens (raw units)")], {8453: GAUGES})
    add("gauge-getReward", [150], "getReward(address account)", "Aerodrome gauge: claim AERO rewards",
        [addr("account", "Rewards for", recipient=True)], {8453: GAUGES})

    # ---- row 151: veAERO ----------------------------------------------
    add("veaero-createLock", [151], "createLock(uint256 value,uint256 lockDuration)", "Lock AERO for veAERO",
        [field("value", "AERO to lock (raw units, 18 decimals)"), field("lockDuration", "Lock duration", "duration")], VEAERO)
    add("veaero-increaseAmount", [151], "increaseAmount(uint256 tokenId,uint256 value)", "Add AERO to a lock",
        [field("tokenId", "Lock (NFT id)"), field("value", "AERO to add (raw units, 18 decimals)")], VEAERO)
    add("veaero-increaseUnlockTime", [151], "increaseUnlockTime(uint256 tokenId,uint256 lockDuration)", "Extend a lock",
        [field("tokenId", "Lock (NFT id)"), field("lockDuration", "New duration", "duration")], VEAERO)
    add("veaero-withdraw", [151], "withdraw(uint256 tokenId)", "Withdraw an expired lock",
        [field("tokenId", "Lock (NFT id)")], VEAERO)
    # Voter: votes and claims for a lock. Bribe and fee rewards go to the
    # lock's owner (Reward.getReward), gauge rewards to the sender.
    add("veaero-vote", [151], "vote(uint256 _tokenId,address[] _poolVote,uint256[] _weights)",
        "Vote with a veAERO lock",
        [field("_tokenId", "Lock (NFT id)"), addr("_poolVote.[]", "Pool (per vote)"),
         field("_weights.[]", "Weight (per vote)")], VOTER)
    add("veaero-reset", [151], "reset(uint256 _tokenId)", "Clear a lock's votes",
        [field("_tokenId", "Lock (NFT id)")], VOTER)
    add("veaero-poke", [151], "poke(uint256 _tokenId)", "Recount a lock's votes",
        [field("_tokenId", "Lock (NFT id)")], VOTER)
    for name, what in (("claimBribes", "Bribe contract"), ("claimFees", "Fee contract")):
        add("veaero-" + name, [151], "%s(address[] _%s,address[][] _tokens,uint256 _tokenId)" % (
            name, "bribes" if name == "claimBribes" else "fees"),
            "Claim voting rewards to the lock's owner",
            [field("_tokenId", "Lock (NFT id)"),
             addr("_%s.[]" % ("bribes" if name == "claimBribes" else "fees"), what)], VOTER)
        # ponytail: _tokens (address[][]) is not shown: the device iterates
        # one array level (compiler: "iterates more than one array"). It only
        # picks which of the contract's reward tokens are paid; the payee is
        # the lock's owner either way.
    add("veaero-claimRewards", [151], "claimRewards(address[] _gauges)", "Claim gauge rewards to you",
        [addr("_gauges.[]", "Gauge")], VOTER)
    add("veaero-rebase-claim", [151], "claim(uint256 _tokenId)", "Claim a lock's rebase",
        [field("_tokenId", "Lock (NFT id)")], REWARDS_DISTRIBUTOR)
    add("veaero-rebase-claimMany", [151], "claimMany(uint256[] _tokenIds)", "Claim rebases of several locks",
        [field("_tokenIds.[]", "Lock (NFT id)")], REWARDS_DISTRIBUTOR)

    # ---- row 18, 80: 0x AllowanceHolder ---------------------------------
    add("zerox-exec", [18, 80], "exec(address operator,address token,uint256 amount,address target,bytes data)",
        "0x swap through AllowanceHolder",
        [tok("amount", "Spend (pulled from you)", "token"), addr("token", "Token you spend"), addr("operator", "Spender (settler)"),
         addr("target", "Call target"), field("data", "Call data"), field("@.value", "ETH sent", "amount")], ALLOWANCE_HOLDER)
    return d


def compile_all():
    out = []
    for d in definitions():
        for chain, contracts in d["where"].items():
            many = isinstance(contracts, list)
            for contract in (contracts if many else [contracts]):
                desc = {"display": {"formats": {d["sig"]: {"intent": d["intent"], "fields": d["fields"]}}}}
                kw = {"any_address": True} if d["any_address"] else {}
                try:
                    prog = C.compile_calldata(desc, d["sig"], chain, contract,
                                              capabilities=C.EXTENDED_CAPABILITIES, **kw)
                    err = None
                except Exception as e:  # reported by the caller
                    prog, err = None, "%s: %s" % (type(e).__name__, e)
                out.append(dict(id="%s-%d%s" % (d["id"], chain, "-" + contract[2:10] if many else ""),
                                rows=d["rows"], chain=chain, contract=contract, selector=sel(d["sig"]),
                                sig=d["sig"], desc=desc, program=prog, error=err,
                                any_address=d["any_address"]))
    return out


if __name__ == "__main__":
    programs = compile_all()
    for p in programs:
        print(p["id"], p["selector"], "OK %d B" % len(p["program"]) if p["program"] else "ERR " + p["error"])
    if any(p["error"] for p in programs):
        raise SystemExit(1)
