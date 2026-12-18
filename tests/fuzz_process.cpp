#include "aacpacker.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    if (size < 2 || size > (1u << 20u)) return 0;

    // 1. fuzz raw_data_block parser, optimizer and verifier directly
    const int sf_idx = static_cast<int>(data[0] % 13u);
    aacpacker::Config cfg;
    cfg.max_threads = 1;
    cfg.on_message = [](aacpacker::MessageLevel, std::string_view) {};
    (void)aacpacker::pack_frame(data + 1, size - 1, sf_idx, cfg);

    // 2. fuzz container parsers (adts / isobmff) via temp file
    static const std::filesystem::path kDir = std::filesystem::temp_directory_path() / "aacpacker_fuzz";
    static const bool kInit = (std::filesystem::create_directories(kDir), true);
    (void)kInit;
    const std::filesystem::path in_p = kDir / "in.bin";
    const std::filesystem::path out_p = kDir / "out.bin";
    {
        std::ofstream o(in_p, std::ios::binary | std::ios::trunc);
        o.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(size));
    }
    if (aacpacker::pack_file(in_p, out_p, cfg)) {
        (void)aacpacker::verify_equal(in_p, out_p, cfg.on_message);
    }
    std::error_code ec;
    std::filesystem::remove(out_p, ec);
    return 0;
}
