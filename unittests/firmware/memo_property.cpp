extern "C" {
#include "keepkey/transport/interface.h"  // C++-safe messages.pb.h
#include "keepkey/firmware/mayachain.h"
#include "keepkey/firmware/thorchain.h"
}

#include "gtest/gtest.h"
#include <cstdint>
#include <cstdio>
#include <random>
#include <set>
#include <string>
#include <vector>

bool kkconfirm_preload(int nYes, int nNo);
int kkconfirm_drain(void);
void kkconfirm_capture_start(void);
std::vector<std::string> kkconfirm_capture_finish(void);

// Check each nonempty field against its label across page breaks. Swap
// limits can be scaled by 1e8 and withdrawal basis points shown as a percent.
namespace {

std::string squash(const std::string& s) {
  std::string out;
  for (char c : s)
    if (c != ' ' && c != '\n') out += c;
  return out;
}

std::vector<std::string> split(const std::string& s) {
  std::vector<std::string> v(1);
  for (char c : s) {
    if (c == ':')
      v.emplace_back();
    else
      v.back() += c;
  }
  return v;
}

bool canonical_uint(const std::string& s, uint64_t* v) {
  if (s.empty() || s.size() > 19 || (s[0] == '0' && s.size() > 1)) return false;
  *v = 0;
  for (char c : s) {
    if (c < '0' || c > '9') return false;
    *v = *v * 10 + (uint64_t)(c - '0');
  }
  return true;
}

bool shown_limit(const std::vector<std::string>& screens, uint64_t* units, bool intermediate) {
  for (const auto& s : screens) {
    const std::string tag = intermediate ? "Intermediate min " : "Swap limit ";
    if (s.compare(0, tag.size(), tag) != 0) continue;
    std::string num =
        s.substr(tag.size(), s.find(' ', tag.size()) - tag.size());
    size_t dot = num.find('.');
    std::string ip = num.substr(0, dot);
    std::string fp = dot == std::string::npos ? "" : num.substr(dot + 1);
    if (fp.size() > 8) return false;
    fp.append(8 - fp.size(), '0');
    uint64_t a = 0, b = 0;
    if (!canonical_uint(ip, &a)) return false;
    for (char c : fp) b = b * 10 + (uint64_t)(c - '0');
    *units = a * 100000000ULL + b;
    return true;
  }
  return false;
}

bool is_swap(const std::string& op) {
  return op == "SWAP" || op == "s" || op == "=";
}
bool is_withdraw(const std::string& op) {
  return op == "WITHDRAW" || op == "wd" || op == "-";
}

// Every field the memo carries, checked against what the screens showed.
std::string unshown_fields(const std::string& memo,
                           const std::vector<std::string>& screens) {
  std::string all;
  std::set<size_t> ends;
  for (const auto& page : screens) {
    all += squash(page);
    ends.insert(all.size());
  }
  const auto f = split(memo);
  const bool maya = mayachain_memoIsMayaOnly(memo.data(), memo.size());
  std::string why;
  if (memo.find('|') != std::string::npos && is_swap(f[0]) && !maya) {
    // THORChain aggregator outbound memo: the whole memo is paged at once.
    // It ends the review: nothing may follow its final address.
    const std::string m = squash(memo);
    const bool last = all.size() >= m.size() &&
                      all.compare(all.size() - m.size(), m.size(), m) == 0;
    return last ? "" : "[whole memo]";
  }
  if (f.size() < 2) return "[missing asset]";
  const size_t dot = f[1].find('.');
  const bool swap = is_swap(f[0]), withdraw = is_withdraw(f[0]);
  const auto asset = "asset" + squash(f[1].substr(dot + 1)) + "onchain" +
                     squash(f[1].substr(0, dot)) + (swap || withdraw ? "" : "pool");
  const auto pos = all.find(asset);
  if (pos == std::string::npos || !ends.count(pos + asset.size()))
    why += "[asset and chain]";
  const char* add[] = {"Pairedaddress", "bpsto", "Affiliatefee"};
  const char* labels[] = {"Confirmto", "Confirmlimit", "bpsto", "Affiliatefee",
                          "DEXaggregator", "Finaltoken", "RawDEXmin"};
  for (size_t i = 2; i < f.size(); i++) {
    std::string t = squash(f[i]);
    if (swap && i == 2 && t.find('/') != std::string::npos)
      t.replace(t.find('/'), 1, "Refundto");
    if (t.empty()) continue;
    std::string label;
    if (withdraw) label = i == 2 ? "" : "Withdrawsingle-sidedas";
    else if (i <= (swap ? 8u : 4u))
      label = (swap ? labels : add)[i - 2];
    if (swap && i == 2 && f[i][0] == '/') label = "Destinationfieldempty";
    if (swap && !maya && i == 4 && t.find('/') != std::string::npos)
      label = "bpseachto";
    const auto token = label + t + (label == "Affiliatefee" ? "bps" : "");
    const auto pos = all.find(token);
    if (!label.empty() && pos != std::string::npos &&
        (label == "Affiliatefee" || ends.count(pos + token.size()))) {
      continue;
    }
    uint64_t v = 0, shown = 0;
    if (swap && i == 3 && canonical_uint(f[3], &v)) {
      const bool agg = !maya && f.size() > 6 && !f[6].empty();
      if (v == 0 &&
          all.find(agg ? "Intermediatemin0" : "Nominimumoutput(limit0)") != std::string::npos)
        continue;
      if (v != 0 && shown_limit(screens, &shown, agg) && shown == v) continue;
    }
    if (withdraw && i == 2 && canonical_uint(f[2], &v) && v <= 10000) {
      char pct[16];
      snprintf(pct, sizeof(pct), "%u.%02u%%", (unsigned)(v / 100),
               (unsigned)(v % 100));
      if (all.find(std::string("Confirmwithdraw") + pct) != std::string::npos)
        continue;
    }
    why += "[" + f[i] + "]";
  }
  return why;
}

ThorchainMemoResult run(const std::string& memo,
                        std::vector<std::string>* screens) {
  if (!kkconfirm_preload(60, 0)) {
    ADD_FAILURE() << "memo preload";
    return THORCHAIN_MEMO_CANCELLED;
  }
  kkconfirm_capture_start();
  ThorchainMemoResult r =
      thorchain_parseConfirmAnyMemo(memo.data(), memo.size());
  *screens = kkconfirm_capture_finish();
  return r;
}

}  // namespace

TEST(MemoProperty, MissingLimitOrChainCannotMatchAnotherField) {
  const std::string memo = "=:ETH.ETH:0xdest:0:kk:30";
  std::vector<std::string> pages = {"Confirm swap asset ETH on chain ETH",
      "Confirm to 0xdest", "Affiliate fee 30 bps to kk"};
  EXPECT_NE("", unshown_fields(memo, pages));
  pages.insert(pages.begin() + 2, "No minimum output (limit 0)");
  EXPECT_EQ("", unshown_fields(memo, pages));
  for (auto bad : {"Affiliate fee 30 bps to kk2", "Affiliate fee 300 bps to kk"})
    EXPECT_NE("", unshown_fields(memo, {pages[0], pages[1], pages[2], bad}));
  const std::string outbound = memo + "|0xfinal";
  EXPECT_EQ("", unshown_fields(outbound, {pages[0], memo, "|0xfinal"}));
  EXPECT_NE("", unshown_fields(outbound, {pages[0], outbound + "0"}));
  EXPECT_NE("", unshown_fields("-:BTC.BTC:5000",
      {"Confirm withdraw 50.00% of asset BTC on chain BTCX"}));
  pages[0] = "Confirm swap asset ETH";
  EXPECT_NE("", unshown_fields(memo, pages));
}

TEST(MemoProperty, OracleAcceptsKnownGoodScreens) {
  std::vector<std::string> screens;
  const std::string m =
      "=:BTC.BTC:bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq:6074:kk:30";
  ASSERT_EQ(THORCHAIN_MEMO_CONFIRMED, run(m, &screens));
  EXPECT_EQ("", unshown_fields(m, screens));
  // A field the screens did not carry is reported.
  EXPECT_NE("", unshown_fields(m + ":hidden", screens));
  EXPECT_EQ(THORCHAIN_MEMO_UNPARSED, run("=:ETH.ETH:dest::t1/t2/t3:20", &screens));
  EXPECT_EQ(THORCHAIN_MEMO_UNPARSED, run("+:BTC.BTC::t1/t2:20", &screens));
  EXPECT_EQ(THORCHAIN_MEMO_UNPARSED, run("=:MAYA.CACAO:dest::t1/t2/t3:20", &screens));
  EXPECT_EQ(THORCHAIN_MEMO_UNPARSED, run("+:MAYA.CACAO::t1/t2:20", &screens));
  EXPECT_EQ(THORCHAIN_MEMO_UNPARSED, run("=:MAYA.CACAO:dest::::agg:token:1|out", &screens));
  kkconfirm_drain();
}

TEST(MemoProperty, EveryFieldOfAConfirmedMemoIsShown) {
  const char* seeds[] = {
      "=:MAYA.CACAO:maya1quvzjwjtt3kharaqk8pd8e84qctjsw22wqttrm/refund:0:kk:30",
      "=:DASH.DASH:XdTw4G5AWW4cogGd7ayybyBNDbuB45UpgH:0/1/0:kk:30",
      "SWAP:KUJI.KUJI:kujira18vhdczjut44gpsy804crfhnd5nq003nz7mtjzx:0",
      "=:BTC.BTC:bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq:0/1/0:kk:30",
      "=:BTC.BTC:bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq:6074:kk:30",
      "=:ETH.USDT-0xdac17f958d2ee523a2206206994597c13d831ec7:"
      "0x41e5560054824ea6b0732e656e3ad64e20e94e45:420:kk:75",
      "=:ETH.ETH:0x41e5560054824ea6b0732e656e3ad64e20e94e45",
      "=:ETH.ETH:0x41e5560054824ea6b0732e656e3ad64e20e94e45:0:kk:30:"
      "0xd37bbe5744d730a1d98d8dc97c42f0ca46ad7146:"
      "0xdac17f958d2ee523a2206206994597c13d831ec7:1",
      "=:ETH.ETH:0x41e5560054824ea6b0732e656e3ad64e20e94e45:0:kk:30:"
      "0xd37bbe5744d730a1d98d8dc97c42f0ca46ad7146:"
      "0xdac17f958d2ee523a2206206994597c13d831ec7:1|"
      "0x41e5560054824ea6b0732e656e3ad64e20e94e45",
      "=:MAYA.CACAO:maya1quvzjwjtt3kharaqk8pd8e84qctjsw22wqttrm:0:kk:30:"
      "aggregator:token:1",
      "+:MAYA.CACAO::kk:30",
      "+:DASH.DASH:maya1quvzjwjtt3kharaqk8pd8e84qctjsw22wqttrm",
      "+:BTC.BTC:thor18vhdczjut44gpsy804crfhnd5nq003nzf5s36n:kk:30",
      "ADD:BTC.BTC:maya1quvzjwjtt3kharaqk8pd8e84qctjsw22wqttrm",
      "-:BTC.BTC:5000",
      "WITHDRAW:BTC.BTC:10000:THOR.RUNE",
      "wd:MAYA.CACAO:2500:MAYA.CACAO",
      "=:THOR.RUNE:thor18vhdczjut44gpsy804crfhnd5nq003nzf5s36n:0:kk:30",
      "=:GAIA.ATOM:cosmos18vhdczjut44gpsy804crfhnd5nq003nz0nf20v:1/1/0",
  };
  const char* junk[] = {":zz",   ":",      "::",     ":extra:fields:here",
                        ":0x00", ":;",     ":kk:30", ":kk:30:unseen",
                        "|x",    ":10001", ":00",    ":0"};
  kkconfirm_drain();  // let an earlier test's decisions land first
  std::mt19937_64 rng(777);
  long confirmed = 0, cancelled = 0, flagged = 0;
  const int kIterations = 20000;
  for (int it = 0; it < kIterations; it++) {
    std::string m = seeds[rng() % (sizeof(seeds) / sizeof(*seeds))];
    for (int j = 0, n = (int)(rng() % 4); j < n; j++) {
      switch (rng() % 6) {
        case 0:
          m += junk[rng() % (sizeof(junk) / sizeof(*junk))];
          break;
        case 1:
          if (!m.empty()) m[rng() % m.size()] = "0:/=.-azAZ|"[rng() % 11];
          break;
        case 2:
          if (!m.empty()) m.erase(rng() % m.size(), 1);
          break;
        case 3:
          m.insert(rng() % (m.size() + 1), 1, " :/.-x0\x7f"[rng() % 8]);
          break;
        case 4:
          if (m.size() > 3) m.resize(rng() % m.size());
          break;
        case 5: {
          auto f = split(m);
          if (f.size() > 1) {
            f.insert(f.begin() + (rng() % f.size()), f[rng() % f.size()]);
            std::string o;
            for (size_t i = 0; i < f.size(); i++) o += (i ? ":" : "") + f[i];
            m = o;
          }
        } break;
      }
    }
    std::vector<std::string> screens;
    const ThorchainMemoResult r = run(m, &screens);
    if (r == THORCHAIN_MEMO_CANCELLED) cancelled++;
    if (r != THORCHAIN_MEMO_CONFIRMED) continue;
    confirmed++;
    const std::string why = unshown_fields(m, screens);
    if (!why.empty()) {
      flagged++;
      ADD_FAILURE() << "unshown " << why << " in memo '" << m << "'";
      if (flagged > 25) break;
    }
  }
  kkconfirm_drain();
  printf("memos %d confirmed %ld cancelled %ld flagged %ld\n", kIterations,
         confirmed, cancelled, flagged);
  // Every memo is accepted screen by screen; a refusal would mean a stale
  // decision leaked in and the property was not tested on that memo.
  EXPECT_EQ(0, cancelled);
  EXPECT_GT(confirmed, kIterations / 5);
}
