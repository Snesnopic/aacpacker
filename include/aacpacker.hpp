#ifndef AACPACKER_HPP
#define AACPACKER_HPP

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace aacpacker {

enum class MessageLevel : uint8_t { info, warning, error };

using MessageSink = std::function<void(MessageLevel, std::string_view)>;
using ParallelFor = std::function<void(std::size_t, const std::function<void(std::size_t)>&)>;

enum class ContainerFormat : uint8_t { unknown, adts, isobmff };

struct Config {
    unsigned max_threads = 0;
    ParallelFor parallel_for;
    MessageSink on_message;

    bool strip_fil_padding = true;
    bool optimize_sections = true;
    bool optimize_global_gain = true;
    bool optimize_headers = true;
    bool optimize_tns = true;
    bool merge_short_groups = true;
    bool strip_mp4_padding = true;
    bool keep_crc = true;
    bool verify = true;
    bool verbose = false;
};

struct Stats {
    ContainerFormat format = ContainerFormat::unknown;
    uint64_t input_bytes = 0;
    uint64_t output_bytes = 0;
    uint64_t frames_total = 0;
    uint64_t frames_parsed = 0;
    uint64_t frames_shrunk = 0;
    uint64_t frames_skipped = 0;
    uint64_t aac_tracks = 0;
    uint64_t fil_saved_bits = 0;
    uint64_t dp_saved_bits = 0;
    uint64_t sfb_saved_bits = 0;
    uint64_t tns_saved_bits = 0;
    uint64_t gg_saved_bits = 0;
    uint64_t cw_saved_bits = 0;
    uint64_t ms_saved_bits = 0;
    uint64_t group_merge_saved_bits = 0;
    uint64_t mp4_padding_saved_bytes = 0;
    uint64_t sbr_fil_preserved = 0;
};

struct FrameResult {
    bool parsed = false;
    bool shrunk = false;
    bool verified = false;
    std::vector<uint8_t> data;
    uint64_t fil_saved_bits = 0;
    uint64_t dp_saved_bits = 0;
    uint64_t sfb_saved_bits = 0;
    uint64_t tns_saved_bits = 0;
    uint64_t gg_saved_bits = 0;
    uint64_t cw_saved_bits = 0;
    uint64_t ms_saved_bits = 0;
    uint64_t group_merge_saved_bits = 0;
    uint64_t sbr_fil_preserved = 0;
};

ContainerFormat detect_format(const std::filesystem::path& path);

FrameResult pack_frame(const uint8_t* raw_data_block, std::size_t size,
                       int sf_idx, const Config& cfg);

bool verify_frame_equal(const uint8_t* a, std::size_t a_size,
                        const uint8_t* b, std::size_t b_size,
                        int sf_idx);

bool pack_file(const std::filesystem::path& input,
               const std::filesystem::path& output,
               const Config& cfg = {},
               Stats* out_stats = nullptr);

bool verify_equal(const std::filesystem::path& a,
                  const std::filesystem::path& b,
                  const Config& cfg);

bool verify_equal(const std::filesystem::path& a,
                  const std::filesystem::path& b,
                  MessageSink on_message = {});

} // namespace aacpacker

#endif // AACPACKER_HPP
