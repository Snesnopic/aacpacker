#include "messages.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <exception>
#include <functional>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace aacpacker::detail {

Messages::Messages(MessageSink sink, bool verbose)
    : sink_(std::move(sink)), verbose_(verbose), owner_(std::this_thread::get_id()) {}

void Messages::report(MessageLevel level, std::string text) {
    if (!sink_) {
        if (level == MessageLevel::info && !verbose_) return;
        std::lock_guard<std::mutex> lock(mutex_);
        FILE* out = (level == MessageLevel::info) ? stdout : stderr;
        const char* prefix = (level == MessageLevel::error) ? "Error: "
                           : (level == MessageLevel::warning) ? "Warning: " : "";
        std::fprintf(out, "%s%s\n", prefix, text.c_str());
        return;
    }
    if (std::this_thread::get_id() == owner_) {
        sink_(level, text);
        return;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    pending_.emplace_back(level, std::move(text));
}

void Messages::flush() {
    if (!sink_) return;
    std::vector<std::pair<MessageLevel, std::string>> queued;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        queued.swap(pending_);
    }
    for (const auto& [level, text] : queued) {
        sink_(level, text);
    }
}

void run_parallel(std::size_t count, const Config& cfg,
                  const std::function<void(std::size_t)>& body) {
    if (count == 0) return;
    if (cfg.parallel_for) {
        cfg.parallel_for(count, body);
        return;
    }
    unsigned threads = cfg.max_threads;
    if (threads == 0) threads = std::thread::hardware_concurrency();
    if (threads <= 1 || count <= 1) {
        for (std::size_t i = 0; i < count; ++i) body(i);
        return;
    }
    threads = static_cast<unsigned>(std::min<std::size_t>(threads, count));

    std::atomic<std::size_t> next{0};
    std::mutex exc_mu;
    std::exception_ptr first_exc;
    std::vector<std::thread> workers;
    workers.reserve(threads - 1);

    auto worker = [&]() {
        try {
            while (true) {
                std::size_t i = next.fetch_add(1, std::memory_order_relaxed);
                if (i >= count) break;
                body(i);
            }
        } catch (...) {
            std::lock_guard<std::mutex> lock(exc_mu);
            if (!first_exc) first_exc = std::current_exception();
        }
    };

    for (unsigned t = 1; t < threads; ++t) workers.emplace_back(worker);
    worker();
    for (auto& w : workers) w.join();
    if (first_exc) std::rethrow_exception(first_exc);
}

std::filesystem::path make_temp_path(const std::filesystem::path& target) {
    static std::atomic<uint64_t> counter{0};
    const uint64_t seq = counter.fetch_add(1, std::memory_order_relaxed);
    const std::size_t tid = std::hash<std::thread::id>{}(std::this_thread::get_id());
    char name[64];
    std::snprintf(name, sizeof(name), ".aacp-%08lx-%llu.tmp",
                  static_cast<unsigned long>(tid & 0xFFFFFFFFUL),
                  static_cast<unsigned long long>(seq));
    return target.parent_path() / name;
}

bool atomic_replace_file(const std::filesystem::path& tmp,
                         const std::filesystem::path& target,
                         std::string& err) {
#ifdef _WIN32
    if (!MoveFileExW(tmp.c_str(), target.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        std::error_code ec;
        std::filesystem::remove(tmp, ec);
        err = "atomic replace failed";
        return false;
    }
    return true;
#else
    std::error_code ec;
    std::filesystem::rename(tmp, target, ec);
    if (ec) {
        std::filesystem::remove(tmp, ec);
        err = "atomic rename failed";
        return false;
    }
    return true;
#endif
}

} // namespace aacpacker::detail
