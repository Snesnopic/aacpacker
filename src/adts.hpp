#ifndef AACPACKER_ADTS_HPP
#define AACPACKER_ADTS_HPP

#include "aacpacker.hpp"
#include "messages.hpp"
#include <filesystem>

namespace aacpacker::detail {

bool is_adts_file(const std::filesystem::path& path);

bool pack_adts_file(const std::filesystem::path& input,
                    const std::filesystem::path& output,
                    const Config& cfg,
                    Messages& msg,
                    Stats* out_stats);

bool verify_adts_equal(const std::filesystem::path& a,
                       const std::filesystem::path& b,
                       const Config& cfg,
                       Messages& msg);

} // namespace aacpacker::detail

#endif // AACPACKER_ADTS_HPP
