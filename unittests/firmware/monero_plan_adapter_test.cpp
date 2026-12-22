// Host-only. Build with tools/monero-e2e/build-plan-adapter.sh <binary> --test.
#define MONERO_PLAN_ADAPTER_TEST
#include "../../tools/monero-e2e/plan-adapter.cpp"

namespace {
using Plan = tools::wallet2::tx_construction_data;

rapidjson::Document convert(const Plan &tx) {
  rapidjson::Document reply;
  reply.SetObject();
  plan_reply(tx, {Exported{}}, reply);
  return reply;
}

void rejects(const Plan &tx, const char *reason) {
  try {
    convert(tx);
  } catch (const std::runtime_error &e) {
    if (std::strcmp(e.what(), reason) == 0) return;
    throw;
  }
  throw std::runtime_error(std::string("accepted ") + reason);
}

void add_id(Plan &tx, crypto::hash8 id) {
  std::string nonce;
  cryptonote::set_encrypted_payment_id_to_tx_extra_nonce(nonce, id);
  require(cryptonote::add_extra_nonce_to_tx_extra(tx.extra, nonce),
          "add nonce");
}
}  // namespace

int main() {
  try {
    Plan tx{};
    tx.use_rct = tx.use_view_tags = true;
    tx.rct_config.bp_version = 4;
    // One matching exported output suffices for the adapter's ownership check.
    cryptonote::tx_source_entry source{};
    source.rct = true;
    source.real_output = 0;
    source.outputs.resize(1);
    source.amount = UINT64_MAX - 1;
    tx.sources.push_back(source);
    source.amount = 1;
    tx.sources.push_back(source);
    tx.splitted_dsts.resize(2);
    tx.splitted_dsts[0].amount = UINT64_MAX - 1;
    tx.splitted_dsts[1].amount = 1;
    require(convert(tx)["fee"].GetUint64() == 0, "exact limit");
    tx.splitted_dsts[1].amount = 2;
    rejects(tx, "output total overflow");
    tx.splitted_dsts[0].amount = tx.splitted_dsts[1].amount = 0;
    tx.sources[1].amount = 2;
    rejects(tx, "input total overflow");
    tx.sources[1].amount = 1;
    tx.splitted_dsts[0].amount = UINT64_MAX - 10;
    require(convert(tx)["fee"].GetUint64() == 10, "fee mismatch");

    tx.splitted_dsts[0].is_integrated = true;
    rejects(tx, "missing integrated payment ID");
    add_id(tx, crypto::null_hash8);
    require(std::string(convert(tx)["payment_id"].GetString()) ==
                "0000000000000000",
            "explicit zero payment ID");
    tx.splitted_dsts[0].is_integrated = false;
    require(!convert(tx).HasMember("payment_id"), "dummy payment ID leaked");
    add_id(tx, crypto::null_hash8);
    rejects(tx, "duplicate payment ID");

    tx.extra.clear();
    crypto::hash8 id = crypto::null_hash8;
    id.data[0] = 1;
    add_id(tx, id);
    rejects(tx, "payment ID without integrated destination");
    tx.splitted_dsts[0].is_integrated = true;
    require(
        std::string(convert(tx)["payment_id"].GetString()) == pod_to_hex(id),
        "integrated payment ID");
    add_id(tx, crypto::null_hash8);
    rejects(tx, "duplicate payment ID");

    /* A second field that is not a payment ID is named for what it is. */
    tx.extra.clear();
    add_id(tx, id);
    require(cryptonote::add_extra_nonce_to_tx_extra(tx.extra, "not an ID"),
            "add nonce");
    rejects(tx, "tx extra carries something other than a short payment ID");
  } catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
  std::cout << "plan adapter tests passed\n";
}
