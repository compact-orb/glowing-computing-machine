#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <nlohmann/json.hpp>

struct sqlite3;
struct sqlite3_stmt;

namespace gcm {

enum class EndpointMode { kEpf, kDirect };

std::string_view endpoint_mode_to_string(EndpointMode mode);
std::optional<EndpointMode> parse_endpoint_mode(std::string_view text);

struct PeerRecord {
    std::string device_id;
    std::string wg_p2p_pubkey;
    std::string assigned_ip;
    std::optional<std::string> endpoint_ip;
    std::optional<int> endpoint_port;
};

struct DnsPolicy {
    std::string domain = "gcm.internal";
    std::vector<std::string> upstreams = {
        "1.1.1.1@853#cloudflare-dns.com",
        "9.9.9.9@853#dns.quad9.net",
    };
};

struct Snapshot {
    std::int64_t revision = 0;
    std::vector<PeerRecord> peers;
    std::unordered_map<std::string, std::string> active_token_hashes;
};

struct RegisterResult {
    bool ok = false;
    bool is_new = false;
    int http_status = 500;
    std::string error_code;
    std::string error_message;
    std::string device_id;
    std::string assigned_ip;
    std::string token_hash;
    std::int64_t revision = 0;
    std::string bearer_token;
    std::vector<PeerRecord> peers;
};

struct EndpointResult {
    bool ok = false;
    bool changed = false;
    int http_status = 500;
    std::string error_code;
    std::string error_message;
    std::optional<std::string> resolved_ip;
    std::optional<int> resolved_port;
    std::int64_t revision = 0;
};

struct AuthResult {
    bool ok = false;
    bool db_error = false;
    std::string device_id;
    std::string token_hash;
    std::optional<std::int64_t> revision;
};

struct EndpointAuthResult {
    bool ok = false;
    bool db_error = false;
    std::string device_id;
    std::string token_hash;
    std::optional<std::string> endpoint_ip;
    std::optional<int> endpoint_port;
    std::string endpoint_mode;
    std::optional<std::int64_t> revision;
};

struct RemoveResult {
    bool ok = false;
    bool found = false;
    int http_status = 500;
    std::string error_code;
    std::string assigned_ip;
    std::string pubkey_prefix;
    std::int64_t revision = 0;
    std::string error_message;
};

struct SubnetRange {
    std::uint32_t network = 0;
    std::uint32_t netmask = 0;
    std::uint32_t first_host = 0;  // skips .0 network and .1 gateway slot
    std::uint32_t last_host = 0;   // skips broadcast
};

using Sha256Digest = std::array<unsigned char, 32>;

bool sha256_raw(std::string_view input, Sha256Digest *out);
std::string sha256_hex(std::string_view input);
std::string random_hex_token(std::size_t num_bytes = 32);
bool constant_time_equal(std::string_view a, std::string_view b);
bool constant_time_equal_fixed(std::string_view a, std::string_view b,
                               std::size_t expected_len = 64);
bool constant_time_equal_prehashed(std::string_view candidate,
                                   const Sha256Digest &expected_digest);

bool parse_ipv4(std::string_view text, std::uint32_t *out = nullptr);
std::string format_ipv4(std::uint32_t ip);
bool is_valid_unicast_ipv4(std::string_view text);
bool is_public_unicast_ipv4(std::string_view text);
bool parse_rfc2544_subnet(std::string_view cidr, SubnetRange *out,
                          std::string *err_msg);
bool is_valid_device_id(std::string_view id);
bool is_valid_dns_domain(std::string_view dom);
bool is_valid_dns_upstream(std::string_view entry);
bool is_valid_wg_pubkey(std::string_view b64);
bool validate_endpoint(const std::optional<std::string> &endpoint_ip,
                       const std::optional<int> &endpoint_port,
                       EndpointMode endpoint_mode,
                       std::string *err_code, std::string *err_msg);
std::string sanitize_request_id(std::string_view raw);

nlohmann::json peer_to_json(const PeerRecord &p);
nlohmann::json dns_policy_to_json(const DnsPolicy &dns);
nlohmann::json snapshot_to_json(const Snapshot &s,
                                const DnsPolicy *dns = nullptr,
                                int p2p_port = 0);

class Store {
public:
    Store() = default;
    ~Store();

    Store(const Store &) = delete;
    Store &operator=(const Store &) = delete;

    bool open(const std::string &db_path, const SubnetRange &subnet,
              std::string *err_msg, int busy_timeout_ms = 5000,
              bool create_if_missing = true);

    RegisterResult register_device(
        const std::string &device_id,
        const std::string &wg_pubkey,
        const std::optional<std::string> &endpoint_ip,
        const std::optional<int> &endpoint_port,
        EndpointMode endpoint_mode = EndpointMode::kEpf);

    AuthResult authenticate_token(std::string_view bearer_token);
    AuthResult authenticate_token_with_revision(std::string_view bearer_token);
    EndpointAuthResult authenticate_token_for_endpoint(
        std::string_view bearer_token);

    EndpointResult update_endpoint(
        const std::string &auth_device_id,
        const std::string &auth_token_hash,
        const std::optional<std::string> &req_device_id,
        const std::optional<std::string> &endpoint_ip,
        const std::optional<int> &endpoint_port,
        EndpointMode endpoint_mode = EndpointMode::kEpf);

    RemoveResult remove_device(
        const std::string &device_id,
        std::optional<std::string_view> required_token_hash = std::nullopt);

    std::optional<std::int64_t> current_revision();
    std::optional<Snapshot> get_snapshot(bool include_token_hashes = true);
    std::uint64_t get_snapshot_calls() const { return get_snapshot_calls_; }
    std::uint64_t is_token_active_calls() const {
        return is_token_active_calls_;
    }
    std::optional<bool> is_token_active(const std::string &device_id,
                                        const std::string &token_hash);
    bool sync_policy_revision(std::string_view policy_hash,
                              std::string *err_msg,
                              bool clear_epf_endpoints = false);

private:
    bool exec_sql(const char *sql, std::string *err_msg);
    bool prepare_statements(std::string *err_msg);
    void finalize_statements();
    void close(bool checkpoint_wal);
    std::optional<std::int64_t> read_revision_locked();
    bool bump_revision_locked(std::int64_t *new_rev, std::string *err_msg);
    std::optional<std::vector<PeerRecord>> fetch_active_peers_locked(
        std::unordered_map<std::string, std::string> *token_hashes = nullptr);

    sqlite3 *db_ = nullptr;
    sqlite3_stmt *stmt_read_revision_ = nullptr;
    sqlite3_stmt *stmt_fetch_active_peers_ = nullptr;
    sqlite3_stmt *stmt_fetch_active_peers_with_tokens_ = nullptr;
    sqlite3_stmt *stmt_is_token_active_ = nullptr;
    sqlite3_stmt *stmt_authenticate_token_ = nullptr;
    sqlite3_stmt *stmt_authenticate_token_with_revision_ = nullptr;
    sqlite3_stmt *stmt_authenticate_token_for_endpoint_ = nullptr;
    sqlite3_stmt *stmt_update_endpoint_precheck_ = nullptr;
    sqlite3_stmt *stmt_update_endpoint_select_ = nullptr;
    sqlite3_stmt *stmt_update_endpoint_ = nullptr;
    sqlite3_stmt *stmt_remove_device_select_ = nullptr;
    sqlite3_stmt *stmt_remove_device_delete_ = nullptr;
    SubnetRange subnet_{};
    std::uint64_t get_snapshot_calls_ = 0;
    std::uint64_t is_token_active_calls_ = 0;
};

} // namespace gcm
