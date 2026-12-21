#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <dirent.h>
#include <fstream>
#include <iostream>
#include <mutex>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

namespace gcm::test {

inline bool all_zero(const unsigned char *buf, std::size_t len) {
    for (std::size_t i = 0; i < len; ++i) {
        if (buf[i] != 0) {
            return false;
        }
    }
    return true;
}

inline bool contains_bytes(const unsigned char *buf, std::size_t len,
                           std::string_view needle) {
    if (needle.empty() || needle.size() > len) {
        return false;
    }
    const auto *n = reinterpret_cast<const unsigned char *>(needle.data());
    return std::search(buf, buf + len, n, n + needle.size()) != buf + len;
}

inline void cleanup_db(const std::string &path) {
    std::remove(path.c_str());
    std::remove((path + "-wal").c_str());
    std::remove((path + "-shm").c_str());
}

inline void remove_temp_dir(const std::string &dir) {
    if (dir.empty()) {
        return;
    }
    if (DIR *d = ::opendir(dir.c_str())) {
        while (struct dirent *ent = ::readdir(d)) {
            const std::string name(ent->d_name);
            if (name != "." && name != "..") {
                std::remove((dir + "/" + name).c_str());
            }
        }
        ::closedir(d);
    }
    ::rmdir(dir.c_str());
}

inline std::mutex &temp_dir_registry_mutex() {
    static std::mutex mu;
    return mu;
}

inline std::vector<std::string> &temp_dir_registry() {
    static std::vector<std::string> dirs;
    return dirs;
}

inline void register_temp_dir(const std::string &dir) {
    std::lock_guard<std::mutex> lock(temp_dir_registry_mutex());
    temp_dir_registry().push_back(dir);
}

inline void unregister_temp_dir(const std::string &dir) {
    std::lock_guard<std::mutex> lock(temp_dir_registry_mutex());
    auto &dirs = temp_dir_registry();
    dirs.erase(std::remove(dirs.begin(), dirs.end(), dir), dirs.end());
}

inline void cleanup_active_temp_dirs() {
    std::vector<std::string> dirs;
    {
        std::lock_guard<std::mutex> lock(temp_dir_registry_mutex());
        dirs.swap(temp_dir_registry());
    }
    for (const auto &dir : dirs) {
        remove_temp_dir(dir);
    }
}

} // namespace gcm::test

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::cerr << __FILE__ << ":" << __LINE__                         \
                      << ": CHECK failed: " << #cond << "\n";                \
            ::gcm::test::cleanup_active_temp_dirs();                         \
            std::abort();                                                    \
        }                                                                    \
    } while (0)

namespace gcm::test {

inline std::string make_wg_pubkey(unsigned int tag) {
    unsigned char raw[32];
    for (unsigned int i = 0; i < 32u; ++i) {
        raw[i] = static_cast<unsigned char>((tag * 37u + i) & 0xFFu);
    }
    raw[0] &= 248u;
    raw[31] &= 127u;
    raw[31] |= 64u;

    static constexpr char kB64[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(44);
    for (std::size_t i = 0; i < 30; i += 3) {
        const unsigned int v =
            (static_cast<unsigned int>(raw[i]) << 16) |
            (static_cast<unsigned int>(raw[i + 1]) << 8) |
            static_cast<unsigned int>(raw[i + 2]);
        out.push_back(kB64[(v >> 18) & 0x3Fu]);
        out.push_back(kB64[(v >> 12) & 0x3Fu]);
        out.push_back(kB64[(v >> 6) & 0x3Fu]);
        out.push_back(kB64[v & 0x3Fu]);
    }
    const unsigned int tail =
        (static_cast<unsigned int>(raw[30]) << 8) |
        static_cast<unsigned int>(raw[31]);
    out.push_back(kB64[(tail >> 10) & 0x3Fu]);
    out.push_back(kB64[(tail >> 4) & 0x3Fu]);
    out.push_back(kB64[(tail << 2) & 0x3Fu]);
    out.push_back('=');
    CHECK(out.size() == 44);
    return out;
}

struct TempDir {
    std::string path;

    explicit TempDir(const char *prefix = "gcm-test") {
        std::string tmpl = std::string("/tmp/") + prefix + "-XXXXXX";
        char *ptr = ::mkdtemp(tmpl.data());
        CHECK(ptr != nullptr);
        path = ptr;
        register_temp_dir(path);
    }

    TempDir(const TempDir &) = delete;
    TempDir &operator=(const TempDir &) = delete;
    TempDir(TempDir &&) = delete;
    TempDir &operator=(TempDir &&) = delete;

    ~TempDir() {
        remove_temp_dir(path);
        unregister_temp_dir(path);
    }

    std::string write_file(const std::string &name,
                           const std::string &content) const {
        std::string full = path + "/" + name;
        std::ofstream ofs(full, std::ios::binary | std::ios::trunc);
        CHECK(ofs.is_open());
        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        ofs.close();
        CHECK(ofs.good());
        return full;
    }
};

struct TempDb {
    std::string dir;
    std::string db_path;

    explicit TempDb(const char *prefix = "gcm-test") {
        std::string tmpl = std::string("/tmp/") + prefix + "-XXXXXX";
        char *ptr = ::mkdtemp(tmpl.data());
        CHECK(ptr != nullptr);
        dir = ptr;
        register_temp_dir(dir);
        db_path = dir + "/control.db";
        cleanup_db(db_path);
    }

    TempDb(const TempDb &) = delete;
    TempDb &operator=(const TempDb &) = delete;
    TempDb(TempDb &&) = delete;
    TempDb &operator=(TempDb &&) = delete;

    ~TempDb() {
        cleanup_db(db_path);
        remove_temp_dir(dir);
        unregister_temp_dir(dir);
    }
};

} // namespace gcm::test
