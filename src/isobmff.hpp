#ifndef AACPACKER_ISOBMFF_HPP
#define AACPACKER_ISOBMFF_HPP

#include "aacpacker.hpp"
#include "messages.hpp"
#include <filesystem>

namespace aacpacker::detail {

bool is_isobmff_file(const std::filesystem::path& path);

bool pack_isobmff_file(const std::filesystem::path& input,
                       const std::filesystem::path& output,
                       const Config& cfg,
                       Messages& msg,
                       Stats* out_stats);

bool verify_isobmff_equal(const std::filesystem::path& a,
                          const std::filesystem::path& b,
                          const Config& cfg,
                          Messages& msg);

} // namespace aacpacker::detail

#endif // AACPACKER_ISOBMFF_HPP
