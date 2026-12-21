#include "store.hpp"

#include <arpa/inet.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <sqlite3.h>

#include <array>
#include <charconv>
#include <ctime>
#include <iostream>
#include <unordered_set>
#include <utility>

namespace gcm {

namespace {

constexpr std::uint32_t kRfc2544Base = 0xC6120000U; // 198.18.0.0
constexpr std::uint32_t kRfc2544Mask = 0xFFFE0000U; // /15

class TxGuard {
public:
    explicit TxGuard(sqlite3 *db) : db_(db) {}
    ~TxGuard() {
        if (active_ && db_ != nullptr) {
            sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
        }
    }
    bool begin(std::string *err_msg, bool deferred = false) {
        const char *sql = deferred ? "BEGIN DEFERRED;" : "BEGIN IMMEDIATE;";
        char *err = nullptr;
        int rc = sqlite3_exec(db_, sql, nullptr, nullptr, &err);
        if (rc != SQLITE_OK) {
            if (err_msg) {
                *err_msg = err ? err : sqlite3_errmsg(db_);
            }
            sqlite3_free(err);
            return false;
        }
        active_ = true;
        return true;
    }
    bool commit(std::string *err_msg) {
        char *err = nullptr;
        int rc = sqlite3_exec(db_, "COMMIT;", nullptr, nullptr, &err);
        if (rc != SQLITE_OK) {
            if (err_msg) {
                *err_msg = err ? err : sqlite3_errmsg(db_);
            }
            sqlite3_free(err);
            return false;
        }
        active_ = false;
        return true;
    }

private:
    sqlite3 *db_ = nullptr;
    bool active_ = false;
};

struct StmtGuard {
    sqlite3_stmt *stmt = nullptr;
    ~StmtGuard() {
        if (stmt != nullptr) {
            sqlite3_finalize(stmt);
        }
    }
};

struct StmtResetGuard {
    sqlite3_stmt *stmt = nullptr;
    explicit StmtResetGuard(sqlite3_stmt *s) : stmt(s) {}
    ~StmtResetGuard() {
        if (stmt != nullptr) {
            sqlite3_reset(stmt);
            sqlite3_clear_bindings(stmt);
        }
    }
    StmtResetGuard(const StmtResetGuard &) = delete;
    StmtResetGuard &operator=(const StmtResetGuard &) = delete;
};

constexpr const char *kSqlReadRevision =
    "SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'revision';";

std::string to_hex(const unsigned char *buf, std::size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        out[2 * i] = kHex[(buf[i] >> 4) & 0xF];
        out[2 * i + 1] = kHex[buf[i] & 0xF];
    }
    return out;
}

bool bind_optional_endpoint(sqlite3_stmt *stmt, int ip_col, int port_col,
                            const std::optional<std::string> &endpoint_ip,
                            const std::optional<int> &endpoint_port) {
    if (endpoint_ip.has_value()) {
        return sqlite3_bind_text(stmt, ip_col, endpoint_ip->c_str(),
                                 static_cast<int>(endpoint_ip->size()),
                                 SQLITE_TRANSIENT) == SQLITE_OK &&
               sqlite3_bind_int(stmt, port_col, *endpoint_port) == SQLITE_OK;
    }
    return sqlite3_bind_null(stmt, ip_col) == SQLITE_OK &&
           sqlite3_bind_null(stmt, port_col) == SQLITE_OK;
}

std::optional<std::string> col_opt_text(sqlite3_stmt *s, int col) {
    if (sqlite3_column_type(s, col) == SQLITE_NULL) {
        return std::nullopt;
    }
    const unsigned char *txt = sqlite3_column_text(s, col);
    int len = sqlite3_column_bytes(s, col);
    if (!txt) {
        return std::string();
    }
    return std::string(reinterpret_cast<const char *>(txt),
                       static_cast<std::size_t>(len));
}

} // namespace

bool validate_endpoint(const std::optional<std::string> &endpoint_ip,
                       const std::optional<int> &endpoint_port,
                       EndpointMode endpoint_mode,
                       std::string *err_code, std::string *err_msg) {
    if (endpoint_ip.has_value() != endpoint_port.has_value()) {
        *err_code = "invalid_endpoint";
        *err_msg = "endpoint_ip and endpoint_port must both be set or null";
        return false;
    }
    if (endpoint_ip.has_value()) {
        bool ip_ok = (endpoint_mode == EndpointMode::kDirect)
                         ? is_public_unicast_ipv4(*endpoint_ip)
                         : is_valid_unicast_ipv4(*endpoint_ip);
        if (!ip_ok || *endpoint_port < 1 || *endpoint_port > 65535) {
            *err_code = "invalid_endpoint";
            *err_msg = (endpoint_mode == EndpointMode::kDirect)
                           ? "Invalid direct-WAN endpoint IP or port"
                           : "Invalid endpoint IP or port";
            return false;
        }
    }
    return true;
}

bool sha256_raw(std::string_view input, Sha256Digest *out) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        return false;
    }
    unsigned int out_len = 0;
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1 &&
              EVP_DigestUpdate(ctx, input.data(), input.size()) == 1 &&
              EVP_DigestFinal_ex(ctx, out->data(), &out_len) == 1 &&
              out_len == 32;
    EVP_MD_CTX_free(ctx);
    return ok;
}

std::string sha256_hex(std::string_view input) {
    Sha256Digest digest{};
    if (!sha256_raw(input, &digest)) {
        return {};
    }
    return to_hex(digest.data(), digest.size());
}

std::string random_hex_token(std::size_t num_bytes) {
    std::vector<unsigned char> buf(num_bytes);
    if (RAND_bytes(buf.data(), static_cast<int>(buf.size())) != 1) {
        return {};
    }
    std::string hex = to_hex(buf.data(), buf.size());
    OPENSSL_cleanse(buf.data(), buf.size());
    return hex;
}

bool constant_time_equal(std::string_view a, std::string_view b) {
    Sha256Digest da{};
    Sha256Digest db{};
    if (!sha256_raw(a, &da) || !sha256_raw(b, &db)) {
        return false;
    }
    return CRYPTO_memcmp(da.data(), db.data(), 32) == 0 && !a.empty();
}

bool constant_time_equal_fixed(std::string_view a, std::string_view b,
                               std::size_t expected_len) {
    if (expected_len == 0 || a.size() != expected_len ||
        b.size() != expected_len) {
        return false;
    }
    return CRYPTO_memcmp(a.data(), b.data(), expected_len) == 0;
}

bool constant_time_equal_prehashed(std::string_view candidate,
                                   const Sha256Digest &expected_digest) {
    if (candidate.empty()) {
        return false;
    }
    Sha256Digest digest{};
    unsigned int out_len = 0;
    if (EVP_Digest(candidate.data(), candidate.size(), digest.data(), &out_len,
                   EVP_sha256(), nullptr) != 1 ||
        out_len != digest.size()) {
        return false;
    }
    bool match = CRYPTO_memcmp(digest.data(), expected_digest.data(),
                               digest.size()) == 0;
    OPENSSL_cleanse(digest.data(), digest.size());
    return match;
}

bool parse_ipv4(std::string_view text, std::uint32_t *out) {
    if (text.empty() || text.size() > 15) {
        return false;
    }
    std::string s(text);
    struct in_addr addr{};
    if (inet_pton(AF_INET, s.c_str(), &addr) != 1) {
        return false;
    }
    std::uint32_t host_ip = ntohl(addr.s_addr);
    if (format_ipv4(host_ip) != text) {
        return false;
    }
    if (out) {
        *out = host_ip;
    }
    return true;
}

std::string format_ipv4(std::uint32_t ip) {
    struct in_addr addr{};
    addr.s_addr = htonl(ip);
    char buf[INET_ADDRSTRLEN] = {};
    if (!inet_ntop(AF_INET, &addr, buf, sizeof(buf))) {
        return {};
    }
    return std::string(buf);
}

std::string_view endpoint_mode_to_string(EndpointMode mode) {
    return (mode == EndpointMode::kDirect) ? "direct" : "epf";
}

std::optional<EndpointMode> parse_endpoint_mode(std::string_view text) {
    if (text == "epf") {
        return EndpointMode::kEpf;
    }
    if (text == "direct") {
        return EndpointMode::kDirect;
    }
    return std::nullopt;
}

bool is_valid_unicast_ipv4(std::string_view text) {
    std::uint32_t ip = 0;
    if (!parse_ipv4(text, &ip)) {
        return false;
    }
    std::uint32_t first_octet = (ip >> 24) & 0xFFU;
    if (first_octet == 0 || first_octet == 127 || first_octet >= 224) {
        return false;
    }
    if ((ip & 0xFFFF0000U) == 0xA9FE0000U) { // 169.254.0.0/16 link-local
        return false;
    }
    return true;
}

bool is_public_unicast_ipv4(std::string_view text) {
    std::uint32_t ip = 0;
    if (!parse_ipv4(text, &ip)) {
        return false;
    }
    std::uint32_t first_octet = (ip >> 24) & 0xFFU;
    if (first_octet == 0 || first_octet == 127 || first_octet >= 224) {
        return false;
    }
    if ((ip & 0xFFFF0000U) == 0xA9FE0000U) { // 169.254.0.0/16 link-local
        return false;
    }
    if ((ip & 0xFF000000U) == 0x0A000000U) { // 10.0.0.0/8
        return false;
    }
    if ((ip & 0xFFF00000U) == 0xAC100000U) { // 172.16.0.0/12
        return false;
    }
    if ((ip & 0xFFFF0000U) == 0xC0A80000U) { // 192.168.0.0/16
        return false;
    }
    if ((ip & 0xFFC00000U) == 0x64400000U) { // 100.64.0.0/10 CGNAT
        return false;
    }
    if ((ip & 0xFFFE0000U) == 0xC6120000U) { // 198.18.0.0/15 RFC 2544
        return false;
    }
    if ((ip & 0xFFFFFF00U) == 0xC0000000U) { // 192.0.0.0/24 IETF protocol
        return false;
    }
    return true;
}

bool parse_rfc2544_subnet(std::string_view cidr, SubnetRange *out,
                          std::string *err_msg) {
    auto slash = cidr.find('/');
    if (slash == std::string_view::npos || slash == 0 ||
        slash + 1 >= cidr.size()) {
        if (err_msg) *err_msg = "Subnet must be in IPv4 CIDR notation";
        return false;
    }
    std::uint32_t net = 0;
    if (!parse_ipv4(cidr.substr(0, slash), &net)) {
        if (err_msg) *err_msg = "Invalid IPv4 address in subnet";
        return false;
    }
    int prefix = -1;
    auto psv = cidr.substr(slash + 1);
    auto res = std::from_chars(psv.data(), psv.data() + psv.size(), prefix);
    if (res.ec != std::errc() || res.ptr != psv.data() + psv.size() ||
        prefix < 15 || prefix > 29) {
        if (err_msg) *err_msg = "Subnet prefix must be /15../29";
        return false;
    }
    std::uint32_t host_mask = (1ULL << (32 - prefix)) - 1U;
    std::uint32_t netmask = ~host_mask;
    if ((net & host_mask) != 0) {
        if (err_msg) *err_msg = "Subnet address has host bits set";
        return false;
    }
    if ((net & kRfc2544Mask) != kRfc2544Base) {
        if (err_msg) *err_msg = "Subnet must fall inside 198.18.0.0/15";
        return false;
    }
    if (out) {
        out->network = net;
        out->netmask = netmask;
        out->first_host = net + 2; // Keep .1 unused to avoid gateway clash
        out->last_host = (net | host_mask) - 1;
    }
    return true;
}

bool is_valid_device_id(std::string_view id) {
    if (id.empty() || id.size() > 63 || id.front() == '-' ||
        id.back() == '-') {
        return false;
    }
    for (unsigned char c : id) {
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                  c == '-';
        if (!ok) {
            return false;
        }
    }
    return true;
}

bool is_valid_dns_domain(std::string_view dom) {
    if (dom.empty() || dom.size() > 253 || dom == "local" ||
        (dom.size() > 6 && dom.substr(dom.size() - 6) == ".local")) {
        return false;
    }
    std::size_t pos = 0;
    while (pos < dom.size()) {
        auto dot = dom.find('.', pos);
        std::string_view lbl =
            (dot == std::string_view::npos)
                ? dom.substr(pos)
                : dom.substr(pos, dot - pos);
        if (!is_valid_device_id(lbl)) {
            return false;
        }
        if (dot == std::string_view::npos) {
            break;
        }
        pos = dot + 1;
        if (pos == dom.size()) {
            return false;
        }
    }
    return true;
}

bool is_valid_sni_host(std::string_view host) {
    if (host.empty() || host.size() > 253) {
        return false;
    }
    std::size_t pos = 0;
    while (pos < host.size()) {
        std::size_t dot = host.find('.', pos);
        if (dot == std::string_view::npos) {
            dot = host.size();
        }
        std::size_t len = dot - pos;
        if (len == 0 || len > 63 || host[pos] == '-' ||
            host[dot - 1] == '-') {
            return false;
        }
        for (std::size_t i = pos; i < dot; ++i) {
            unsigned char c = static_cast<unsigned char>(host[i]);
            bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '-';
            if (!ok) {
                return false;
            }
        }
        pos = dot + 1;
        if (pos == host.size()) {
            return false;
        }
    }
    return true;
}

bool is_valid_dns_upstream(std::string_view entry) {
    if (entry.empty() || entry.size() > 256) {
        return false;
    }
    auto hash = entry.find('#');
    if (hash == std::string_view::npos || hash == 0 ||
        hash + 1 >= entry.size()) {
        return false;
    }
    std::string_view hp = entry.substr(0, hash);
    std::string_view sni = entry.substr(hash + 1);
    if (!is_valid_sni_host(sni)) {
        return false;
    }
    auto at = hp.find('@');
    if (at == std::string_view::npos || at == 0 || at + 1 >= hp.size()) {
        return false;
    }
    std::string_view ip = hp.substr(0, at);
    std::string_view port_sv = hp.substr(at + 1);
    int port = 0;
    auto pr = std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(),
                              port);
    if (pr.ec != std::errc() || pr.ptr != port_sv.data() + port_sv.size() ||
        port < 1 || port > 65535) {
        return false;
    }
    if (!ip.empty() && ip.front() == '[' && ip.back() == ']' && ip.size() > 2) {
        ip = ip.substr(1, ip.size() - 2);
    }
    struct in6_addr a6 {};
    std::string ip_str(ip);
    return parse_ipv4(ip) || ::inet_pton(AF_INET6, ip_str.c_str(), &a6) == 1;
}

bool is_valid_wg_pubkey(std::string_view b64) {
    if (b64.size() != 44 || b64[43] != '=') {
        return false;
    }
    // RFC 4648 canonical base64 for 32 bytes requires 2 zero padding bits.
    static constexpr std::string_view kCanonicalLast = "AEIMQUYcgkosw048";
    if (kCanonicalLast.find(b64[42]) == std::string_view::npos) {
        return false;
    }
    for (std::size_t i = 0; i < 43; ++i) {
        unsigned char c = static_cast<unsigned char>(b64[i]);
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '+' || c == '/';
        if (!ok) {
            return false;
        }
    }
    unsigned char out[48] = {};
    int decoded = EVP_DecodeBlock(
        out, reinterpret_cast<const unsigned char *>(b64.data()), 44);
    if (decoded < 0) {
        return false;
    }
    return decoded == 33 || decoded == 32;
}

std::string sanitize_request_id(std::string_view raw) {
    std::string out;
    out.reserve(64);
    for (unsigned char c : raw) {
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (ok) {
            out.push_back(static_cast<char>(c));
            if (out.size() == 64) {
                break;
            }
        }
    }
    if (out.empty()) {
        return random_hex_token(8);
    }
    return out;
}

nlohmann::json peer_to_json(const PeerRecord &p) {
    nlohmann::json obj = {
        {"device_id", p.device_id},
        {"wg_p2p_pubkey", p.wg_p2p_pubkey},
        {"assigned_ip", p.assigned_ip},
        {"endpoint_ip", nullptr},
        {"endpoint_port", nullptr},
    };
    if (p.endpoint_ip.has_value() && p.endpoint_port.has_value()) {
        obj["endpoint_ip"] = *p.endpoint_ip;
        obj["endpoint_port"] = *p.endpoint_port;
    }
    return obj;
}

nlohmann::json dns_policy_to_json(const DnsPolicy &dns) {
    return {
        {"domain", dns.domain},
        {"upstreams", dns.upstreams},
    };
}

nlohmann::json snapshot_to_json(const Snapshot &s, const DnsPolicy *dns,
                                int p2p_port) {
    nlohmann::json arr = nlohmann::json::array();
    for (const auto &p : s.peers) {
        arr.push_back(peer_to_json(p));
    }
    nlohmann::json j = {
        {"schema_version", 1},
        {"revision", s.revision},
        {"peers", std::move(arr)},
    };
    if (dns != nullptr) {
        j["dns"] = dns_policy_to_json(*dns);
    }
    if (p2p_port > 0) {
        j["p2p_port"] = p2p_port;
    } else {
        j["p2p_port"] = nullptr;
    }
    return j;
}

Store::~Store() {
    close(true);
}

void Store::finalize_statements() {
    sqlite3_stmt **stmts[] = {
        &stmt_read_revision_,
        &stmt_fetch_active_peers_,
        &stmt_fetch_active_peers_with_tokens_,
        &stmt_is_token_active_,
        &stmt_authenticate_token_,
        &stmt_authenticate_token_with_revision_,
        &stmt_authenticate_token_for_endpoint_,
        &stmt_update_endpoint_precheck_,
        &stmt_update_endpoint_select_,
        &stmt_update_endpoint_,
        &stmt_remove_device_select_,
        &stmt_remove_device_delete_,
    };
    for (sqlite3_stmt **slot : stmts) {
        if (*slot != nullptr) {
            sqlite3_finalize(*slot);
            *slot = nullptr;
        }
    }
}

void Store::close(bool checkpoint_wal) {
    finalize_statements();
    if (db_ != nullptr) {
        if (checkpoint_wal) {
            sqlite3_wal_checkpoint_v2(db_, nullptr, SQLITE_CHECKPOINT_TRUNCATE,
                                      nullptr, nullptr);
        }
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

bool Store::prepare_statements(std::string *err_msg) {
    auto prepare_one = [&](sqlite3_stmt **slot, const char *sql) -> bool {
        if (*slot != nullptr) {
            return true;
        }
        if (sqlite3_prepare_v3(db_, sql, -1, SQLITE_PREPARE_PERSISTENT, slot,
                               nullptr) != SQLITE_OK) {
            if (err_msg != nullptr) {
                *err_msg = sqlite3_errmsg(db_);
            }
            return false;
        }
        return true;
    };
    return prepare_one(&stmt_read_revision_, kSqlReadRevision) &&
           prepare_one(
               &stmt_fetch_active_peers_,
               "SELECT device_id, wg_p2p_pubkey, assigned_ip, endpoint_ip, "
               "endpoint_port FROM devices WHERE revoked = 0 "
               "ORDER BY assigned_ip ASC;") &&
           prepare_one(
               &stmt_fetch_active_peers_with_tokens_,
               "SELECT device_id, wg_p2p_pubkey, assigned_ip, endpoint_ip, "
               "endpoint_port, token_hash FROM devices WHERE revoked = 0 "
               "ORDER BY assigned_ip ASC;") &&
           prepare_one(
               &stmt_is_token_active_,
               "SELECT token_hash, revoked FROM devices "
               "WHERE device_id = ?1;") &&
           prepare_one(
               &stmt_authenticate_token_,
               "SELECT device_id, token_hash, revoked FROM devices "
               "WHERE token_hash = ?1;") &&
           prepare_one(
               &stmt_authenticate_token_with_revision_,
               "SELECT device_id, token_hash, revoked, "
               "(SELECT CAST(value AS INTEGER) FROM meta "
               "WHERE key = 'revision') "
               "FROM devices WHERE token_hash = ?1;") &&
           prepare_one(
               &stmt_authenticate_token_for_endpoint_,
               "SELECT device_id, token_hash, endpoint_ip, endpoint_port, "
               "endpoint_mode, revoked, "
               "(SELECT CAST(value AS INTEGER) FROM meta "
               "WHERE key = 'revision') "
               "FROM devices WHERE token_hash = ?1;") &&
           prepare_one(
               &stmt_update_endpoint_precheck_,
               "SELECT token_hash, endpoint_ip, endpoint_port, "
               "endpoint_mode, revoked, "
               "(SELECT CAST(value AS INTEGER) FROM meta "
               "WHERE key = 'revision') "
               "FROM devices WHERE device_id = ?1;") &&
           prepare_one(
               &stmt_update_endpoint_select_,
               "SELECT token_hash, endpoint_ip, endpoint_port, "
               "endpoint_mode, revoked FROM devices WHERE device_id = ?1;") &&
           prepare_one(
               &stmt_update_endpoint_,
               "UPDATE devices SET endpoint_ip = ?1, endpoint_port = ?2, "
               "endpoint_mode = ?3, updated_at = ?4 WHERE device_id = ?5;") &&
           prepare_one(
               &stmt_remove_device_select_,
               "SELECT assigned_ip, wg_p2p_pubkey, token_hash, revoked "
               "FROM devices WHERE device_id = ?1;") &&
           prepare_one(
               &stmt_remove_device_delete_,
               "DELETE FROM devices WHERE device_id = ?1;");
}

bool Store::exec_sql(const char *sql, std::string *err_msg) {
    char *err = nullptr;
    int rc = sqlite3_exec(db_, sql, nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        if (err_msg) {
            *err_msg = err ? err : sqlite3_errmsg(db_);
        }
        sqlite3_free(err);
        return false;
    }
    return true;
}

bool Store::open(const std::string &db_path, const SubnetRange &subnet,
                 std::string *err_msg, int busy_timeout_ms,
                 bool create_if_missing) {
    close(false);
    subnet_ = subnet;
    int flags = SQLITE_OPEN_READWRITE;
    if (create_if_missing) {
        flags |= SQLITE_OPEN_CREATE;
    }
    int rc = sqlite3_open_v2(db_path.c_str(), &db_, flags, nullptr);
    if (rc != SQLITE_OK) {
        if (err_msg) {
            *err_msg = db_ ? sqlite3_errmsg(db_) : "sqlite3_open_v2 failed";
        }
        close(false);
        return false;
    }
    sqlite3_busy_timeout(db_, busy_timeout_ms);

    auto fail_open = [&](std::string msg) -> bool {
        if (err_msg) {
            *err_msg = std::move(msg);
        }
        close(false);
        return false;
    };

    static constexpr const char *kInitSql = R"SQL(
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA foreign_keys=ON;
PRAGMA journal_size_limit=1048576;
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY,
    wg_p2p_pubkey TEXT NOT NULL UNIQUE,
    assigned_ip TEXT NOT NULL UNIQUE,
    endpoint_ip TEXT,
    endpoint_port INTEGER,
    endpoint_mode TEXT NOT NULL DEFAULT 'epf',
    token_hash TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
);
INSERT OR IGNORE INTO meta (key, value) VALUES ('schema_version', '1');
INSERT OR IGNORE INTO meta (key, value) VALUES ('revision', '0');
)SQL";
    std::string init_err;
    if (!exec_sql(kInitSql, &init_err)) {
        return fail_open(std::move(init_err));
    }

    std::string ver_err;
    bool ver_ok = false;
    {
        StmtGuard st;
        do {
            if (sqlite3_prepare_v2(
                    db_,
                    "SELECT value FROM meta WHERE key = 'schema_version';",
                    -1, &st.stmt, nullptr) != SQLITE_OK) {
                ver_err = sqlite3_errmsg(db_);
                break;
            }
            int vrc = sqlite3_step(st.stmt);
            if (vrc != SQLITE_ROW) {
                ver_err = "Missing meta.schema_version";
                break;
            }
            auto ver = col_opt_text(st.stmt, 0);
            if (!ver.has_value() || *ver != "1") {
                ver_err = "Unsupported DB schema_version";
                break;
            }
            ver_ok = true;
        } while (false);
    }
    if (!ver_ok) {
        return fail_open(std::move(ver_err));
    }

    std::string mig_err;
    bool mig_ok = false;
    int purged = 0;
    std::int64_t new_rev = 0;
    {
        TxGuard tx(db_);
        do {
            if (!tx.begin(&mig_err)) {
                break;
            }
            bool has_endpoint_mode = false;
            {
                StmtGuard col_st;
                if (sqlite3_prepare_v2(db_, "PRAGMA table_info(devices);", -1,
                                       &col_st.stmt, nullptr) != SQLITE_OK) {
                    mig_err = sqlite3_errmsg(db_);
                    break;
                }
                int prc = SQLITE_OK;
                while ((prc = sqlite3_step(col_st.stmt)) == SQLITE_ROW) {
                    auto name = col_opt_text(col_st.stmt, 1);
                    if (name.has_value() && *name == "endpoint_mode") {
                        has_endpoint_mode = true;
                    }
                }
                if (prc != SQLITE_DONE) {
                    mig_err = sqlite3_errmsg(db_);
                    break;
                }
            }
            if (!has_endpoint_mode) {
                if (!exec_sql(
                        "ALTER TABLE devices ADD COLUMN endpoint_mode TEXT "
                        "NOT NULL DEFAULT 'epf';",
                        &mig_err)) {
                    break;
                }
            }
            if (!exec_sql("DELETE FROM devices WHERE revoked != 0;",
                          &mig_err)) {
                break;
            }
            purged = sqlite3_changes(db_);
            if (purged > 0 && !bump_revision_locked(&new_rev, &mig_err)) {
                break;
            }
            if (!exec_sql(
                    "CREATE INDEX IF NOT EXISTS idx_devices_token_hash "
                    "ON devices(token_hash);",
                    &mig_err)) {
                break;
            }
            if (!tx.commit(&mig_err)) {
                break;
            }
            mig_ok = true;
        } while (false);
    }
    if (!mig_ok) {
        return fail_open(std::move(mig_err));
    }
    std::string prep_err;
    if (!prepare_statements(&prep_err)) {
        return fail_open(std::move(prep_err));
    }
    if (purged > 0) {
        std::cerr << "Migrated " << purged
                  << " legacy revoked device row(s) (revision=" << new_rev
                  << ")\n";
    }
    return true;
}

std::optional<std::int64_t> Store::read_revision_locked() {
    if (db_ == nullptr) {
        return std::nullopt;
    }
    if (stmt_read_revision_ == nullptr) {
        if (sqlite3_prepare_v3(db_, kSqlReadRevision, -1,
                               SQLITE_PREPARE_PERSISTENT, &stmt_read_revision_,
                               nullptr) != SQLITE_OK) {
            return std::nullopt;
        }
    }
    StmtResetGuard guard(stmt_read_revision_);
    if (sqlite3_step(stmt_read_revision_) == SQLITE_ROW) {
        return sqlite3_column_int64(stmt_read_revision_, 0);
    }
    return std::nullopt;
}

bool Store::bump_revision_locked(std::int64_t *new_rev, std::string *err_msg) {
    if (!exec_sql(
            "UPDATE meta SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT) "
            "WHERE key = 'revision';",
            err_msg)) {
        return false;
    }
    auto rev = read_revision_locked();
    if (!rev.has_value()) {
        if (err_msg != nullptr) {
            *err_msg = "Failed to read meta.revision";
        }
        return false;
    }
    *new_rev = *rev;
    return true;
}

std::optional<std::vector<PeerRecord>> Store::fetch_active_peers_locked(
    std::unordered_map<std::string, std::string> *token_hashes) {
    std::vector<PeerRecord> peers;
    if (token_hashes != nullptr) {
        token_hashes->clear();
    }
    sqlite3_stmt *stmt = token_hashes != nullptr
                             ? stmt_fetch_active_peers_with_tokens_
                             : stmt_fetch_active_peers_;
    if (stmt == nullptr) {
        return std::nullopt;
    }
    StmtResetGuard guard(stmt);
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        PeerRecord p;
        p.device_id = col_opt_text(stmt, 0).value_or("");
        p.wg_p2p_pubkey = col_opt_text(stmt, 1).value_or("");
        p.assigned_ip = col_opt_text(stmt, 2).value_or("");
        p.endpoint_ip = col_opt_text(stmt, 3);
        if (sqlite3_column_type(stmt, 4) != SQLITE_NULL) {
            p.endpoint_port = sqlite3_column_int(stmt, 4);
        }
        if (token_hashes != nullptr) {
            token_hashes->emplace(p.device_id,
                                  col_opt_text(stmt, 5).value_or(""));
        }
        peers.push_back(std::move(p));
    }
    if (rc != SQLITE_DONE) {
        return std::nullopt;
    }
    return peers;
}

std::optional<std::int64_t> Store::current_revision() {
    return read_revision_locked();
}

std::optional<Snapshot> Store::get_snapshot(bool include_token_hashes) {
    ++get_snapshot_calls_;
    Snapshot snap;
    TxGuard tx(db_);
    if (!tx.begin(nullptr, true)) {
        return std::nullopt;
    }
    auto rev = read_revision_locked();
    auto peers = fetch_active_peers_locked(
        include_token_hashes ? &snap.active_token_hashes : nullptr);
    if (!rev.has_value() || !peers.has_value() || !tx.commit(nullptr)) {
        return std::nullopt;
    }
    snap.revision = *rev;
    snap.peers = std::move(*peers);
    return snap;
}

std::optional<bool> Store::is_token_active(const std::string &device_id,
                                           const std::string &token_hash) {
    ++is_token_active_calls_;
    if (stmt_is_token_active_ == nullptr) {
        return std::nullopt;
    }
    StmtResetGuard guard(stmt_is_token_active_);
    if (sqlite3_bind_text(stmt_is_token_active_, 1, device_id.c_str(),
                          static_cast<int>(device_id.size()),
                          SQLITE_TRANSIENT) != SQLITE_OK) {
        return std::nullopt;
    }
    int rc = sqlite3_step(stmt_is_token_active_);
    if (rc == SQLITE_ROW) {
        auto db_hash = col_opt_text(stmt_is_token_active_, 0).value_or("");
        int revoked = sqlite3_column_int(stmt_is_token_active_, 1);
        return revoked == 0 &&
               constant_time_equal_fixed(token_hash, db_hash);
    }
    if (rc == SQLITE_DONE) {
        return false;
    }
    return std::nullopt;
}

AuthResult Store::authenticate_token(std::string_view bearer_token) {
    AuthResult res;
    if (bearer_token.empty()) {
        return res;
    }
    if (stmt_authenticate_token_ == nullptr) {
        res.db_error = true;
        return res;
    }
    std::string hash = sha256_hex(bearer_token);
    if (hash.empty()) {
        res.db_error = true;
        return res;
    }
    StmtResetGuard guard(stmt_authenticate_token_);
    if (sqlite3_bind_text(stmt_authenticate_token_, 1, hash.c_str(),
                          static_cast<int>(hash.size()),
                          SQLITE_TRANSIENT) != SQLITE_OK) {
        res.db_error = true;
        return res;
    }
    int rc = sqlite3_step(stmt_authenticate_token_);
    if (rc == SQLITE_DONE) {
        return res;
    }
    if (rc != SQLITE_ROW) {
        res.db_error = true;
        return res;
    }
    auto db_hash = col_opt_text(stmt_authenticate_token_, 1).value_or("");
    int revoked = sqlite3_column_int(stmt_authenticate_token_, 2);
    if (revoked != 0 || !constant_time_equal_fixed(hash, db_hash)) {
        return res;
    }
    res.ok = true;
    res.device_id = col_opt_text(stmt_authenticate_token_, 0).value_or("");
    res.token_hash = std::move(hash);
    return res;
}

AuthResult Store::authenticate_token_with_revision(
    std::string_view bearer_token) {
    AuthResult res;
    if (bearer_token.empty()) {
        return res;
    }
    if (stmt_authenticate_token_with_revision_ == nullptr) {
        res.db_error = true;
        return res;
    }
    std::string hash = sha256_hex(bearer_token);
    if (hash.empty()) {
        res.db_error = true;
        return res;
    }
    StmtResetGuard guard(stmt_authenticate_token_with_revision_);
    if (sqlite3_bind_text(stmt_authenticate_token_with_revision_, 1,
                          hash.c_str(), static_cast<int>(hash.size()),
                          SQLITE_TRANSIENT) != SQLITE_OK) {
        res.db_error = true;
        return res;
    }
    int rc = sqlite3_step(stmt_authenticate_token_with_revision_);
    if (rc == SQLITE_DONE) {
        return res;
    }
    if (rc != SQLITE_ROW) {
        res.db_error = true;
        return res;
    }
    auto db_hash =
        col_opt_text(stmt_authenticate_token_with_revision_, 1).value_or("");
    int revoked =
        sqlite3_column_int(stmt_authenticate_token_with_revision_, 2);
    if (revoked != 0 || !constant_time_equal_fixed(hash, db_hash)) {
        return res;
    }
    res.ok = true;
    res.device_id =
        col_opt_text(stmt_authenticate_token_with_revision_, 0).value_or("");
    res.token_hash = std::move(hash);
    if (sqlite3_column_type(stmt_authenticate_token_with_revision_, 3) !=
        SQLITE_NULL) {
        res.revision =
            sqlite3_column_int64(stmt_authenticate_token_with_revision_, 3);
    }
    return res;
}

EndpointAuthResult Store::authenticate_token_for_endpoint(
    std::string_view bearer_token) {
    EndpointAuthResult res;
    if (bearer_token.empty()) {
        return res;
    }
    if (stmt_authenticate_token_for_endpoint_ == nullptr) {
        res.db_error = true;
        return res;
    }
    std::string hash = sha256_hex(bearer_token);
    if (hash.empty()) {
        res.db_error = true;
        return res;
    }
    StmtResetGuard guard(stmt_authenticate_token_for_endpoint_);
    if (sqlite3_bind_text(stmt_authenticate_token_for_endpoint_, 1,
                          hash.c_str(), static_cast<int>(hash.size()),
                          SQLITE_TRANSIENT) != SQLITE_OK) {
        res.db_error = true;
        return res;
    }
    int rc = sqlite3_step(stmt_authenticate_token_for_endpoint_);
    if (rc == SQLITE_DONE) {
        return res;
    }
    if (rc != SQLITE_ROW) {
        res.db_error = true;
        return res;
    }
    auto db_hash =
        col_opt_text(stmt_authenticate_token_for_endpoint_, 1).value_or("");
    int revoked = sqlite3_column_int(stmt_authenticate_token_for_endpoint_, 5);
    if (revoked != 0 || !constant_time_equal_fixed(hash, db_hash)) {
        return res;
    }
    res.ok = true;
    res.device_id =
        col_opt_text(stmt_authenticate_token_for_endpoint_, 0).value_or("");
    res.token_hash = std::move(hash);
    res.endpoint_ip = col_opt_text(stmt_authenticate_token_for_endpoint_, 2);
    if (sqlite3_column_type(stmt_authenticate_token_for_endpoint_, 3) !=
        SQLITE_NULL) {
        res.endpoint_port =
            sqlite3_column_int(stmt_authenticate_token_for_endpoint_, 3);
    }
    res.endpoint_mode =
        col_opt_text(stmt_authenticate_token_for_endpoint_, 4).value_or("epf");
    if (sqlite3_column_type(stmt_authenticate_token_for_endpoint_, 6) !=
        SQLITE_NULL) {
        res.revision =
            sqlite3_column_int64(stmt_authenticate_token_for_endpoint_, 6);
    }
    return res;
}

RegisterResult Store::register_device(
    const std::string &device_id,
    const std::string &wg_pubkey,
    const std::optional<std::string> &endpoint_ip,
    const std::optional<int> &endpoint_port,
    EndpointMode endpoint_mode) {
    RegisterResult out;
    if (!is_valid_device_id(device_id)) {
        out.http_status = 422;
        out.error_code = "invalid_device_id";
        out.error_message = "Invalid device_id";
        return out;
    }
    if (!is_valid_wg_pubkey(wg_pubkey)) {
        out.http_status = 422;
        out.error_code = "invalid_pubkey";
        out.error_message = "Invalid wg_p2p_pubkey";
        return out;
    }
    std::string ep_code, ep_msg;
    if (!validate_endpoint(endpoint_ip, endpoint_port, endpoint_mode, &ep_code,
                           &ep_msg)) {
        out.http_status = 422;
        out.error_code = std::move(ep_code);
        out.error_message = std::move(ep_msg);
        return out;
    }

    std::string raw_tok = random_hex_token(32);
    struct CleanseGuard {
        std::string &s;
        ~CleanseGuard() {
            if (!s.empty()) {
                OPENSSL_cleanse(s.data(), s.size());
            }
        }
    } tok_guard{raw_tok};
    if (raw_tok.empty()) {
        out.error_code = "crypto_error";
        out.error_message = "Failed to generate token";
        return out;
    }
    std::string tok_hash = sha256_hex(raw_tok);
    if (tok_hash.empty()) {
        out.http_status = 500;
        out.error_code = "crypto_error";
        out.error_message = "Failed to hash token";
        return out;
    }
    std::string_view mode_sv = endpoint_mode_to_string(endpoint_mode);
    std::int64_t now = static_cast<std::int64_t>(std::time(nullptr));

    std::string err_msg;
    TxGuard tx(db_);
    if (!tx.begin(&err_msg)) {
        out.error_code = "db_error";
        out.error_message = err_msg;
        return out;
    }

    // Check existing device_id row first.
    {
        StmtGuard st;
        if (sqlite3_prepare_v2(
                db_,
                "SELECT wg_p2p_pubkey, assigned_ip FROM devices "
                "WHERE device_id = ?1;",
                -1, &st.stmt, nullptr) != SQLITE_OK) {
            out.error_code = "db_error";
            out.error_message = sqlite3_errmsg(db_);
            return out;
        }
        if (sqlite3_bind_text(st.stmt, 1, device_id.c_str(),
                              static_cast<int>(device_id.size()),
                              SQLITE_TRANSIENT) != SQLITE_OK) {
            out.error_code = "db_error";
            out.error_message = sqlite3_errmsg(db_);
            return out;
        }
        int step = sqlite3_step(st.stmt);
        if (step != SQLITE_ROW && step != SQLITE_DONE) {
            out.error_code = "db_error";
            out.error_message = sqlite3_errmsg(db_);
            return out;
        }
        if (step == SQLITE_ROW) {
            std::string cur_pub = col_opt_text(st.stmt, 0).value_or("");
            std::string cur_ip = col_opt_text(st.stmt, 1).value_or("");
            if (cur_pub != wg_pubkey) {
                out.http_status = 409;
                out.error_code = "pubkey_mismatch";
                out.error_message = "device_id bound to a different pubkey";
                return out;
            }

            StmtGuard upd;
            if (sqlite3_prepare_v2(
                    db_,
                    "UPDATE devices SET token_hash = ?1, endpoint_ip = ?2, "
                    "endpoint_port = ?3, endpoint_mode = ?4, updated_at = ?5 "
                    "WHERE device_id = ?6;",
                    -1, &upd.stmt, nullptr) != SQLITE_OK) {
                out.error_code = "db_error";
                out.error_message = sqlite3_errmsg(db_);
                return out;
            }
            if (sqlite3_bind_text(upd.stmt, 1, tok_hash.c_str(),
                                  static_cast<int>(tok_hash.size()),
                                  SQLITE_TRANSIENT) != SQLITE_OK ||
                !bind_optional_endpoint(upd.stmt, 2, 3, endpoint_ip,
                                        endpoint_port) ||
                sqlite3_bind_text(upd.stmt, 4, mode_sv.data(),
                                  static_cast<int>(mode_sv.size()),
                                  SQLITE_TRANSIENT) != SQLITE_OK ||
                sqlite3_bind_int64(upd.stmt, 5, now) != SQLITE_OK ||
                sqlite3_bind_text(upd.stmt, 6, device_id.c_str(),
                                  static_cast<int>(device_id.size()),
                                  SQLITE_TRANSIENT) != SQLITE_OK) {
                out.error_code = "db_error";
                out.error_message = sqlite3_errmsg(db_);
                return out;
            }
            if (sqlite3_step(upd.stmt) != SQLITE_DONE) {
                out.error_code = "db_error";
                out.error_message = sqlite3_errmsg(db_);
                return out;
            }
            std::int64_t rev = 0;
            if (!bump_revision_locked(&rev, &err_msg)) {
                out.error_code = "db_error";
                out.error_message = err_msg;
                return out;
            }
            auto peers = fetch_active_peers_locked();
            if (!peers.has_value() || !tx.commit(&err_msg)) {
                out.error_code = "db_error";
                out.error_message = peers.has_value() ? err_msg
                                                      : sqlite3_errmsg(db_);
                return out;
            }
            out.ok = true;
            out.is_new = false;
            out.http_status = 200;
            out.device_id = device_id;
            out.assigned_ip = cur_ip;
            out.token_hash = std::move(tok_hash);
            out.revision = rev;
            out.bearer_token = std::move(raw_tok);
            out.peers = std::move(*peers);
            return out;
        }
    }

    // Check whether pubkey is already owned by another device_id.
    {
        StmtGuard st;
        if (sqlite3_prepare_v2(
                db_, "SELECT device_id FROM devices WHERE wg_p2p_pubkey = ?1;",
                -1, &st.stmt, nullptr) != SQLITE_OK) {
            out.error_code = "db_error";
            out.error_message = sqlite3_errmsg(db_);
            return out;
        }
        if (sqlite3_bind_text(st.stmt, 1, wg_pubkey.c_str(),
                              static_cast<int>(wg_pubkey.size()),
                              SQLITE_TRANSIENT) != SQLITE_OK) {
            out.error_code = "db_error";
            out.error_message = sqlite3_errmsg(db_);
            return out;
        }
        int step = sqlite3_step(st.stmt);
        if (step == SQLITE_ROW) {
            out.http_status = 409;
            out.error_code = "pubkey_conflict";
            out.error_message = "wg_p2p_pubkey belongs to another device";
            return out;
        }
        if (step != SQLITE_DONE) {
            out.error_code = "db_error";
            out.error_message = sqlite3_errmsg(db_);
            return out;
        }
    }

    // Allocate first unused host IP in subnet_.
    std::unordered_set<std::uint32_t> used_ips;
    {
        StmtGuard st;
        if (sqlite3_prepare_v2(
                db_, "SELECT assigned_ip FROM devices WHERE revoked = 0;",
                -1, &st.stmt, nullptr) != SQLITE_OK) {
            out.error_code = "db_error";
            out.error_message = sqlite3_errmsg(db_);
            return out;
        }
        int step = SQLITE_OK;
        while ((step = sqlite3_step(st.stmt)) == SQLITE_ROW) {
            std::uint32_t val = 0;
            if (parse_ipv4(col_opt_text(st.stmt, 0).value_or(""), &val)) {
                used_ips.insert(val);
            }
        }
        if (step != SQLITE_DONE) {
            out.error_code = "db_error";
            out.error_message = sqlite3_errmsg(db_);
            return out;
        }
    }

    std::string chosen_ip;
    for (std::uint32_t ip = subnet_.first_host; ip <= subnet_.last_host;
         ++ip) {
        if (used_ips.find(ip) == used_ips.end()) {
            chosen_ip = format_ipv4(ip);
            break;
        }
    }
    if (chosen_ip.empty()) {
        out.http_status = 409;
        out.error_code = "ip_pool_exhausted";
        out.error_message = "No free IPv4 addresses remain in subnet";
        return out;
    }

    {
        StmtGuard ins;
        if (sqlite3_prepare_v2(
                db_,
                "INSERT INTO devices (device_id, wg_p2p_pubkey, "
                "assigned_ip, endpoint_ip, endpoint_port, endpoint_mode, "
                "token_hash, revoked, updated_at) "
                "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8);",
                -1, &ins.stmt, nullptr) != SQLITE_OK) {
            out.error_code = "db_error";
            out.error_message = sqlite3_errmsg(db_);
            return out;
        }
        if (sqlite3_bind_text(ins.stmt, 1, device_id.c_str(),
                              static_cast<int>(device_id.size()),
                              SQLITE_TRANSIENT) != SQLITE_OK ||
            sqlite3_bind_text(ins.stmt, 2, wg_pubkey.c_str(),
                              static_cast<int>(wg_pubkey.size()),
                              SQLITE_TRANSIENT) != SQLITE_OK ||
            sqlite3_bind_text(ins.stmt, 3, chosen_ip.c_str(),
                              static_cast<int>(chosen_ip.size()),
                              SQLITE_TRANSIENT) != SQLITE_OK ||
            !bind_optional_endpoint(ins.stmt, 4, 5, endpoint_ip,
                                    endpoint_port) ||
            sqlite3_bind_text(ins.stmt, 6, mode_sv.data(),
                              static_cast<int>(mode_sv.size()),
                              SQLITE_TRANSIENT) != SQLITE_OK ||
            sqlite3_bind_text(ins.stmt, 7, tok_hash.c_str(),
                              static_cast<int>(tok_hash.size()),
                              SQLITE_TRANSIENT) != SQLITE_OK ||
            sqlite3_bind_int64(ins.stmt, 8, now) != SQLITE_OK) {
            out.error_code = "db_error";
            out.error_message = sqlite3_errmsg(db_);
            return out;
        }
        if (sqlite3_step(ins.stmt) != SQLITE_DONE) {
            out.error_code = "db_error";
            out.error_message = sqlite3_errmsg(db_);
            return out;
        }
    }

    std::int64_t rev = 0;
    if (!bump_revision_locked(&rev, &err_msg)) {
        out.error_code = "db_error";
        out.error_message = err_msg;
        return out;
    }
    auto peers = fetch_active_peers_locked();
    if (!peers.has_value() || !tx.commit(&err_msg)) {
        out.error_code = "db_error";
        out.error_message = peers.has_value() ? err_msg
                                              : sqlite3_errmsg(db_);
        return out;
    }

    out.ok = true;
    out.is_new = true;
    out.http_status = 200;
    out.device_id = device_id;
    out.assigned_ip = std::move(chosen_ip);
    out.token_hash = std::move(tok_hash);
    out.revision = rev;
    out.bearer_token = std::move(raw_tok);
    out.peers = std::move(*peers);
    return out;
}

EndpointResult Store::update_endpoint(
    const std::string &auth_device_id,
    const std::string &auth_token_hash,
    const std::optional<std::string> &req_device_id,
    const std::optional<std::string> &endpoint_ip,
    const std::optional<int> &endpoint_port,
    EndpointMode endpoint_mode) {
    EndpointResult out;
    if (req_device_id.has_value() && *req_device_id != auth_device_id) {
        out.http_status = 403;
        out.error_code = "device_mismatch";
        out.error_message = "device_id does not match bearer token";
        return out;
    }
    std::string ep_code, ep_msg;
    if (!validate_endpoint(endpoint_ip, endpoint_port, endpoint_mode, &ep_code,
                           &ep_msg)) {
        out.http_status = 422;
        out.error_code = std::move(ep_code);
        out.error_message = std::move(ep_msg);
        return out;
    }

    std::string_view mode_sv = endpoint_mode_to_string(endpoint_mode);

    // Read-only autocommit pre-check: short-circuit unchanged refreshes and
    // invalid/revoked tokens without acquiring the SQLite write lock.
    {
        if (stmt_update_endpoint_precheck_ == nullptr) {
            out.error_code = "db_error";
            out.error_message = db_ ? sqlite3_errmsg(db_) : "Store not open";
            return out;
        }
        StmtResetGuard guard(stmt_update_endpoint_precheck_);
        if (sqlite3_bind_text(stmt_update_endpoint_precheck_, 1,
                              auth_device_id.c_str(),
                              static_cast<int>(auth_device_id.size()),
                              SQLITE_TRANSIENT) != SQLITE_OK) {
            out.error_code = "db_error";
            out.error_message = sqlite3_errmsg(db_);
            return out;
        }
        int step = sqlite3_step(stmt_update_endpoint_precheck_);
        if (step != SQLITE_ROW && step != SQLITE_DONE) {
            out.error_code = "db_error";
            out.error_message = sqlite3_errmsg(db_);
            return out;
        }
        if (step != SQLITE_ROW) {
            out.http_status = 401;
            out.error_code = "invalid_token";
            out.error_message = "Invalid or removed bearer token";
            return out;
        }
        auto db_tok_hash =
            col_opt_text(stmt_update_endpoint_precheck_, 0).value_or("");
        auto db_ip = col_opt_text(stmt_update_endpoint_precheck_, 1);
        std::optional<int> db_port;
        if (sqlite3_column_type(stmt_update_endpoint_precheck_, 2) !=
            SQLITE_NULL) {
            db_port = sqlite3_column_int(stmt_update_endpoint_precheck_, 2);
        }
        std::string db_mode =
            col_opt_text(stmt_update_endpoint_precheck_, 3).value_or("epf");
        int revoked = sqlite3_column_int(stmt_update_endpoint_precheck_, 4);
        if (revoked != 0 ||
            !constant_time_equal_fixed(auth_token_hash, db_tok_hash)) {
            out.http_status = 401;
            out.error_code = "invalid_token";
            out.error_message = "Invalid or removed bearer token";
            return out;
        }
        if (db_ip == endpoint_ip && db_port == endpoint_port &&
            db_mode == mode_sv) {
            if (sqlite3_column_type(stmt_update_endpoint_precheck_, 5) ==
                SQLITE_NULL) {
                out.error_code = "db_error";
                out.error_message = "Failed to read meta.revision";
                return out;
            }
            out.ok = true;
            out.changed = false;
            out.http_status = 200;
            out.revision =
                sqlite3_column_int64(stmt_update_endpoint_precheck_, 5);
            out.resolved_ip = endpoint_ip;
            out.resolved_port = endpoint_port;
            return out;
        }
    }

    std::string err_msg;
    TxGuard tx(db_);
    if (!tx.begin(&err_msg)) {
        out.error_code = "db_error";
        out.error_message = err_msg;
        return out;
    }

    std::optional<std::string> db_ip;
    std::optional<int> db_port;
    std::string db_mode;
    {
        if (stmt_update_endpoint_select_ == nullptr) {
            out.error_code = "db_error";
            out.error_message = db_ ? sqlite3_errmsg(db_) : "Store not open";
            return out;
        }
        StmtResetGuard guard(stmt_update_endpoint_select_);
        if (sqlite3_bind_text(stmt_update_endpoint_select_, 1,
                              auth_device_id.c_str(),
                              static_cast<int>(auth_device_id.size()),
                              SQLITE_TRANSIENT) != SQLITE_OK) {
            out.error_code = "db_error";
            out.error_message = sqlite3_errmsg(db_);
            return out;
        }
        int step = sqlite3_step(stmt_update_endpoint_select_);
        if (step != SQLITE_ROW && step != SQLITE_DONE) {
            out.error_code = "db_error";
            out.error_message = sqlite3_errmsg(db_);
            return out;
        }
        if (step != SQLITE_ROW) {
            out.http_status = 401;
            out.error_code = "invalid_token";
            out.error_message = "Invalid or removed bearer token";
            return out;
        }
        auto db_tok_hash =
            col_opt_text(stmt_update_endpoint_select_, 0).value_or("");
        db_ip = col_opt_text(stmt_update_endpoint_select_, 1);
        if (sqlite3_column_type(stmt_update_endpoint_select_, 2) !=
            SQLITE_NULL) {
            db_port = sqlite3_column_int(stmt_update_endpoint_select_, 2);
        }
        db_mode =
            col_opt_text(stmt_update_endpoint_select_, 3).value_or("epf");
        int revoked = sqlite3_column_int(stmt_update_endpoint_select_, 4);
        if (revoked != 0 ||
            !constant_time_equal_fixed(auth_token_hash, db_tok_hash)) {
            out.http_status = 401;
            out.error_code = "invalid_token";
            out.error_message = "Invalid or removed bearer token";
            return out;
        }
    }

    if (db_ip == endpoint_ip && db_port == endpoint_port &&
        db_mode == mode_sv) {
        auto cur_rev = read_revision_locked();
        if (!cur_rev.has_value() || !tx.commit(&err_msg)) {
            out.error_code = "db_error";
            out.error_message = cur_rev.has_value()
                                    ? err_msg
                                    : "Failed to read meta.revision";
            return out;
        }
        out.ok = true;
        out.changed = false;
        out.http_status = 200;
        out.revision = *cur_rev;
        out.resolved_ip = endpoint_ip;
        out.resolved_port = endpoint_port;
        return out;
    }

    std::int64_t now = static_cast<std::int64_t>(std::time(nullptr));
    {
        if (stmt_update_endpoint_ == nullptr) {
            out.error_code = "db_error";
            out.error_message = db_ ? sqlite3_errmsg(db_) : "Store not open";
            return out;
        }
        StmtResetGuard guard(stmt_update_endpoint_);
        if (!bind_optional_endpoint(stmt_update_endpoint_, 1, 2, endpoint_ip,
                                    endpoint_port) ||
            sqlite3_bind_text(stmt_update_endpoint_, 3, mode_sv.data(),
                              static_cast<int>(mode_sv.size()),
                              SQLITE_TRANSIENT) != SQLITE_OK ||
            sqlite3_bind_int64(stmt_update_endpoint_, 4, now) != SQLITE_OK ||
            sqlite3_bind_text(stmt_update_endpoint_, 5, auth_device_id.c_str(),
                              static_cast<int>(auth_device_id.size()),
                              SQLITE_TRANSIENT) != SQLITE_OK) {
            out.error_code = "db_error";
            out.error_message = sqlite3_errmsg(db_);
            return out;
        }
        if (sqlite3_step(stmt_update_endpoint_) != SQLITE_DONE) {
            out.error_code = "db_error";
            out.error_message = sqlite3_errmsg(db_);
            return out;
        }
    }

    std::int64_t rev = 0;
    if (!bump_revision_locked(&rev, &err_msg) || !tx.commit(&err_msg)) {
        out.error_code = "db_error";
        out.error_message = err_msg;
        return out;
    }

    out.ok = true;
    out.changed = true;
    out.http_status = 200;
    out.revision = rev;
    out.resolved_ip = endpoint_ip;
    out.resolved_port = endpoint_port;
    return out;
}

RemoveResult Store::remove_device(
    const std::string &device_id,
    std::optional<std::string_view> required_token_hash) {
    RemoveResult out;
    std::string err_msg;
    TxGuard tx(db_);
    if (!tx.begin(&err_msg)) {
        out.http_status = 500;
        out.error_code = "db_error";
        out.error_message = err_msg;
        return out;
    }

    std::string assigned_ip;
    std::string pubkey;
    std::string db_tok_hash;
    int revoked = 0;
    {
        if (stmt_remove_device_select_ == nullptr) {
            out.http_status = 500;
            out.error_code = "db_error";
            out.error_message = db_ ? sqlite3_errmsg(db_) : "Store not open";
            return out;
        }
        StmtResetGuard guard(stmt_remove_device_select_);
        if (sqlite3_bind_text(stmt_remove_device_select_, 1, device_id.c_str(),
                              static_cast<int>(device_id.size()),
                              SQLITE_TRANSIENT) != SQLITE_OK) {
            out.http_status = 500;
            out.error_code = "db_error";
            out.error_message = sqlite3_errmsg(db_);
            return out;
        }
        int step = sqlite3_step(stmt_remove_device_select_);
        if (step != SQLITE_ROW && step != SQLITE_DONE) {
            out.http_status = 500;
            out.error_code = "db_error";
            out.error_message = sqlite3_errmsg(db_);
            return out;
        }
        if (step != SQLITE_ROW) {
            out.found = false;
            if (required_token_hash.has_value()) {
                out.http_status = 401;
                out.error_code = "invalid_token";
                out.error_message = "Invalid or removed bearer token";
            } else {
                out.http_status = 404;
                out.error_code = "not_found";
                out.error_message = "Device not found: " + device_id;
            }
            return out;
        }
        assigned_ip = col_opt_text(stmt_remove_device_select_, 0).value_or("");
        pubkey = col_opt_text(stmt_remove_device_select_, 1).value_or("");
        db_tok_hash = col_opt_text(stmt_remove_device_select_, 2).value_or("");
        revoked = sqlite3_column_int(stmt_remove_device_select_, 3);
    }
    if (required_token_hash.has_value() &&
        (revoked != 0 ||
         !constant_time_equal_fixed(*required_token_hash, db_tok_hash))) {
        out.found = false;
        out.http_status = 401;
        out.error_code = "invalid_token";
        out.error_message = "Invalid or removed bearer token";
        return out;
    }

    {
        if (stmt_remove_device_delete_ == nullptr) {
            out.http_status = 500;
            out.error_code = "db_error";
            out.error_message = db_ ? sqlite3_errmsg(db_) : "Store not open";
            return out;
        }
        StmtResetGuard guard(stmt_remove_device_delete_);
        if (sqlite3_bind_text(stmt_remove_device_delete_, 1, device_id.c_str(),
                              static_cast<int>(device_id.size()),
                              SQLITE_TRANSIENT) != SQLITE_OK) {
            out.http_status = 500;
            out.error_code = "db_error";
            out.error_message = sqlite3_errmsg(db_);
            return out;
        }
        if (sqlite3_step(stmt_remove_device_delete_) != SQLITE_DONE) {
            out.http_status = 500;
            out.error_code = "db_error";
            out.error_message = sqlite3_errmsg(db_);
            return out;
        }
    }

    std::int64_t rev = 0;
    if (!bump_revision_locked(&rev, &err_msg) || !tx.commit(&err_msg)) {
        out.http_status = 500;
        out.error_code = "db_error";
        out.error_message = err_msg;
        return out;
    }

    out.ok = true;
    out.found = true;
    out.http_status = 200;
    out.assigned_ip = std::move(assigned_ip);
    out.pubkey_prefix = pubkey.substr(0, 8);
    out.revision = rev;
    return out;
}

bool Store::sync_policy_revision(std::string_view policy_hash,
                                 std::string *err_msg,
                                 bool clear_epf_endpoints) {
    TxGuard tx(db_);
    if (!tx.begin(err_msg)) {
        return false;
    }
    std::optional<std::string> prev_hash;
    {
        StmtGuard st;
        if (sqlite3_prepare_v2(
                db_, "SELECT value FROM meta WHERE key = 'policy_hash';", -1,
                &st.stmt, nullptr) != SQLITE_OK) {
            if (err_msg) *err_msg = sqlite3_errmsg(db_);
            return false;
        }
        int step = sqlite3_step(st.stmt);
        if (step == SQLITE_ROW) {
            prev_hash = col_opt_text(st.stmt, 0).value_or("");
        } else if (step != SQLITE_DONE) {
            if (err_msg) *err_msg = sqlite3_errmsg(db_);
            return false;
        }
    }
    int cleared_rows = 0;
    int direct_preserved = 0;
    if (clear_epf_endpoints) {
        if (!exec_sql("UPDATE devices SET endpoint_ip = NULL, "
                      "endpoint_port = NULL WHERE revoked = 0 AND "
                      "endpoint_mode = 'epf' AND "
                      "(endpoint_ip IS NOT NULL OR endpoint_port IS NOT NULL);",
                      err_msg)) {
            return false;
        }
        cleared_rows = sqlite3_changes(db_);
        StmtGuard cnt;
        if (sqlite3_prepare_v2(
                db_,
                "SELECT COUNT(*) FROM devices WHERE revoked = 0 AND "
                "endpoint_mode = 'direct' AND "
                "(endpoint_ip IS NOT NULL OR endpoint_port IS NOT NULL);",
                -1, &cnt.stmt, nullptr) != SQLITE_OK) {
            if (err_msg) *err_msg = sqlite3_errmsg(db_);
            return false;
        }
        int cnt_rc = sqlite3_step(cnt.stmt);
        if (cnt_rc == SQLITE_ROW) {
            direct_preserved = sqlite3_column_int(cnt.stmt, 0);
        } else if (cnt_rc != SQLITE_DONE) {
            if (err_msg) *err_msg = sqlite3_errmsg(db_);
            return false;
        }
    }
    const bool policy_changed =
        !prev_hash.has_value() || *prev_hash != policy_hash;
    const bool revision_bumped =
        prev_hash.has_value() && (policy_changed || cleared_rows > 0);
    if (!policy_changed && cleared_rows == 0) {
        if (!tx.commit(err_msg)) {
            return false;
        }
        std::cerr << "Policy synced (epf_cleared=" << cleared_rows
                  << ", direct_preserved=" << direct_preserved
                  << ", revision_bumped=0)\n";
        return true;
    }
    if (policy_changed) {
        const char *sql =
            prev_hash.has_value()
                ? "UPDATE meta SET value = ?1 WHERE key = 'policy_hash';"
                : "INSERT INTO meta (key, value) VALUES ('policy_hash', ?1);";
        StmtGuard st;
        if (sqlite3_prepare_v2(db_, sql, -1, &st.stmt, nullptr) != SQLITE_OK) {
            if (err_msg) *err_msg = sqlite3_errmsg(db_);
            return false;
        }
        if (sqlite3_bind_text(st.stmt, 1, policy_hash.data(),
                              static_cast<int>(policy_hash.size()),
                              SQLITE_TRANSIENT) != SQLITE_OK) {
            if (err_msg) *err_msg = sqlite3_errmsg(db_);
            return false;
        }
        if (sqlite3_step(st.stmt) != SQLITE_DONE) {
            if (err_msg) *err_msg = sqlite3_errmsg(db_);
            return false;
        }
    }
    if (revision_bumped) {
        std::int64_t new_rev = 0;
        if (!bump_revision_locked(&new_rev, err_msg)) {
            return false;
        }
    }
    if (!tx.commit(err_msg)) {
        return false;
    }
    std::cerr << "Policy synced (epf_cleared=" << cleared_rows
              << ", direct_preserved=" << direct_preserved
              << ", revision_bumped=" << (revision_bumped ? 1 : 0) << ")\n";
    return true;
}

} // namespace gcm
