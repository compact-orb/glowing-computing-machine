#pragma once

#include "crypto.hpp"
#include "json_codec.hpp"
#include "validators.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

struct sqlite3;

namespace gcm {

inline constexpr const char *kInternalDbErrorMessage =
    "Internal database error";

class TxGuard;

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
    SecretString bearer_token;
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

bool evaluate_unchanged_endpoint(
    const std::optional<std::string> &current_ip,
    const std::optional<int> &current_port,
    std::string_view current_mode,
    const std::optional<std::int64_t> &current_revision,
    const std::optional<std::string> &requested_ip,
    const std::optional<int> &requested_port,
    EndpointMode requested_mode,
    EndpointResult *out);

class Store {
public:
    Store();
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
    struct PreparedStmtTable;
    struct DeviceEndpointState;
    enum class ExistingDeviceStatus {
        kNotFound,
        kRotated,
        kError,
    };

    std::string db_errmsg() const;
    template <typename ResultT>
    ResultT make_db_error(std::string_view op, std::string_view detail) const;
    template <typename ResultT>
    ResultT make_db_error(std::string_view op) const;
    template <typename ResultT>
    bool begin_write_tx(TxGuard *tx, std::string_view op,
                        ResultT *err_out) const;
    template <typename ResultT>
    bool commit_revision_bump(TxGuard *tx, std::string_view op,
                              std::int64_t *rev_out, ResultT *err_out);
    bool exec_sql(const char *sql, std::string *err_msg);
    bool check_schema_version(std::string *err_msg);
    bool run_migrations(int *purged_out, std::int64_t *new_rev_out,
                        std::string *err_msg);
    bool prepare_statements(std::string *err_msg);
    void finalize_statements();
    void close(bool checkpoint_wal);
    std::optional<std::int64_t> read_revision_locked();
    bool bump_revision_locked(std::int64_t *new_rev, std::string *err_msg);
    std::optional<std::vector<PeerRecord>> fetch_active_peers_locked(
        std::unordered_map<std::string, std::string> *token_hashes = nullptr);
    EndpointAuthResult authenticate_token_row(std::string_view bearer_token);
    static bool validate_register_inputs(
        const std::string &device_id,
        const std::string &wg_pubkey,
        const std::optional<std::string> &endpoint_ip,
        const std::optional<int> &endpoint_port,
        EndpointMode endpoint_mode,
        RegisterResult *err_out);
    ExistingDeviceStatus rotate_existing_device_locked(
        const std::string &device_id,
        const std::string &wg_pubkey,
        const std::string &tok_hash,
        const std::optional<std::string> &endpoint_ip,
        const std::optional<int> &endpoint_port,
        std::string_view mode_sv,
        std::int64_t now,
        std::string *assigned_ip_out,
        RegisterResult *err_out);
    bool check_pubkey_available_locked(const std::string &wg_pubkey,
                                       RegisterResult *err_out);
    bool allocate_ip_locked(std::string *chosen_ip_out,
                            RegisterResult *err_out);
    bool load_verified_endpoint_state(const std::string &device_id,
                                      const std::string &auth_token_hash,
                                      DeviceEndpointState *state,
                                      EndpointResult *err_out);
    bool read_policy_hash_locked(std::optional<std::string> *hash_out,
                                 std::string *err_msg);
    bool upsert_policy_hash_locked(std::string_view policy_hash, bool exists,
                                   std::string *err_msg);
    bool clear_epf_endpoints_locked(int *cleared_out,
                                    int *direct_preserved_out,
                                    std::string *err_msg);

    sqlite3 *db_ = nullptr;
    std::unique_ptr<PreparedStmtTable> stmts_;
    SubnetRange subnet_{};
    std::uint64_t get_snapshot_calls_ = 0;
    std::uint64_t is_token_active_calls_ = 0;
};

} // namespace gcm
