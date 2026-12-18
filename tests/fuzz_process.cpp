#include "aacpacker.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>

#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

namespace {

std::filesystem::path fuzz_dir() {
#ifdef _WIN32
    const auto pid = static_cast<long long>(_getpid());
#else
    const auto pid = static_cast<long long>(getpid());
#endif
    const std::filesystem::path dir =
        std::filesystem::temp_directory_path() / ("aacpacker_fuzz_" + std::to_string(pid));
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    return dir;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    if (size < 2 || size > (1u << 20u)) return 0;

    aacpacker::Config cfg;
    cfg.max_threads = 1;
    cfg.on_message = [](aacpacker::MessageLevel, std::string_view) {};

    // 1. fuzz raw_data_block parser, optimizer and semantic verifier directly
    const int sf_idx = static_cast<int>(data[0] % 13u);
    const auto fr = aacpacker::pack_frame(data + 1, size - 1, sf_idx, cfg);
    if (fr.parsed) {
        if (!aacpacker::verify_frame_equal(data + 1, size - 1, fr.data.data(), fr.data.size(), sf_idx)) {
            std::abort();
        }
        const auto fr2 = aacpacker::pack_frame(fr.data.data(), fr.data.size(), sf_idx, cfg);
        if (fr2.parsed &&
            !aacpacker::verify_frame_equal(data + 1, size - 1, fr2.data.data(), fr2.data.size(), sf_idx)) {
            std::abort();
        }
    }

    // 2. fuzz container parsers (adts with/without crc, isobmff) via per-pid temp files
    static const std::filesystem::path kDir = fuzz_dir();
    const std::filesystem::path in_p = kDir / "in.bin";
    const std::filesystem::path out_p = kDir / "out.bin";
    {
        std::ofstream o(in_p, std::ios::binary | std::ios::trunc);
        o.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(size));
    }
    if (aacpacker::pack_file(in_p, out_p, cfg)) {
        if (!aacpacker::verify_equal(in_p, out_p, cfg.on_message)) {
            std::abort();
        }
    }
    if (size >= 9 && data[0] == 0xFFu && (data[1] & 0xF7u) == 0xF0u) {
        aacpacker::Config strip_cfg = cfg;
        strip_cfg.keep_crc = false;
        if (aacpacker::pack_file(in_p, out_p, strip_cfg)) {
            if (!aacpacker::verify_equal(in_p, out_p, strip_cfg.on_message)) {
                std::abort();
            }
        }
    }
    std::error_code ec;
    std::filesystem::remove(out_p, ec);
    return 0;
}
