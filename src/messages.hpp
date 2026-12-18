#ifndef AACPACKER_MESSAGES_HPP
#define AACPACKER_MESSAGES_HPP

#include "aacpacker.hpp"
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace aacpacker::detail {

class Messages {
public:
    explicit Messages(MessageSink sink = {}, bool verbose = false);
    Messages(const Messages&) = delete;
    Messages& operator=(const Messages&) = delete;

    void report(MessageLevel level, std::string text);
    void flush();

private:
    MessageSink sink_;
    bool verbose_ = false;
    std::thread::id owner_;
    std::mutex mutex_;
    std::vector<std::pair<MessageLevel, std::string>> pending_;
};

void run_parallel(std::size_t count, const Config& cfg,
                  const std::function<void(std::size_t)>& body);

std::filesystem::path resolve_replace_target(const std::filesystem::path& target);
std::filesystem::path make_temp_path(const std::filesystem::path& target);
bool atomic_replace_file(const std::filesystem::path& tmp,
                         const std::filesystem::path& target,
                         std::string& err);

} // namespace aacpacker::detail

#endif // AACPACKER_MESSAGES_HPP
