#include "aacpacker.hpp"

#include <cstdio>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <string>
#include <vector>

#ifndef AACPACKER_VERSION
#define AACPACKER_VERSION "1.0.0"
#endif

namespace {

void print_help() {
    std::fprintf(stderr,
        "Usage: aacpacker [options] <input> [output]\n"
        "       aacpacker --verify <file_a> <file_b>\n\n"
        "Losslessly repacks AAC-LC / HE-AAC bitstreams in ADTS (.aac) and ISOBMFF (.m4a/.mp4/.mov).\n"
        "If [output] is omitted, repacks <input> atomically in place.\n\n"
        "Options:\n"
        "  -t, --threads <N>          worker threads (0 = auto)\n"
        "  -v, --verbose              print per-tactic byte savings\n"
        "      --strip-crc            drop 16-bit ADTS frame CRCs\n"
        "      --no-strip-mp4-padding keep free/skip/wide boxes in MP4/M4A\n"
        "      --no-verify            skip built-in canonical verification\n"
        "      --verify <A> <B>       check lossless equivalence of two files\n"
        "  -h, --help                 show this help and exit\n"
        "      --version              print version and exit\n");
}

bool to_ascii_flag(const std::filesystem::path& p, std::string& out) {
#ifdef _WIN32
    const std::wstring& w = p.native();
    out.clear();
    out.reserve(w.size());
    for (wchar_t ch : w) {
        if (static_cast<unsigned int>(ch) > 0x7Fu) return false;
        out.push_back(static_cast<char>(ch));
    }
    return true;
#else
    out = p.native();
    return true;
#endif
}

int run_cli(const std::vector<std::filesystem::path>& args) {
    if (args.empty()) {
        print_help();
        return EXIT_SUCCESS;
    }
    aacpacker::Config cfg;
    bool verify_mode = false;
    std::vector<std::filesystem::path> pos;

    for (std::size_t i = 0; i < args.size(); ++i) {
        std::string arg;
        const bool ascii = to_ascii_flag(args[i], arg);
        if (ascii && (arg == "-h" || arg == "--help")) {
            print_help();
            return EXIT_SUCCESS;
        }
        if (ascii && arg == "--version") {
            std::printf("aacpacker %s\n", AACPACKER_VERSION);
            return EXIT_SUCCESS;
        }
        if (ascii && (arg == "-v" || arg == "--verbose")) {
            cfg.verbose = true;
        } else if (ascii && arg == "--strip-crc") {
            cfg.keep_crc = false;
        } else if (ascii && arg == "--no-strip-mp4-padding") {
            cfg.strip_mp4_padding = false;
        } else if (ascii && arg == "--no-verify") {
            cfg.verify = false;
        } else if (ascii && arg == "--verify") {
            verify_mode = true;
        } else if (ascii && (arg == "-t" || arg == "--threads")) {
            if (i + 1u >= args.size()) {
                std::fprintf(stderr, "Error: %s requires an argument\n", arg.c_str());
                return EXIT_FAILURE;
            }
            std::string val_str;
            if (!to_ascii_flag(args[++i], val_str)) {
                std::fprintf(stderr, "Error: invalid thread count\n");
                return EXIT_FAILURE;
            }
            char* end = nullptr;
            const long v = std::strtol(val_str.c_str(), &end, 10);
            if (!end || *end != '\0' || v < 0 || v > 1024) {
                std::fprintf(stderr, "Error: invalid thread count\n");
                return EXIT_FAILURE;
            }
            cfg.max_threads = static_cast<unsigned>(v);
        } else if (ascii && !arg.empty() && arg[0] == '-') {
            std::fprintf(stderr, "Error: unknown option '%s'\n", arg.c_str());
            return EXIT_FAILURE;
        } else {
            pos.push_back(args[i]);
        }
    }

    if (verify_mode) {
        if (pos.size() != 2u) {
            std::fprintf(stderr, "Error: --verify requires two file paths\n");
            return EXIT_FAILURE;
        }
        const bool ok = aacpacker::verify_equal(pos[0], pos[1], cfg);
        if (cfg.verbose) std::printf("%s\n", ok ? "OK" : "MISMATCH");
        return ok ? EXIT_SUCCESS : EXIT_FAILURE;
    }

    if (pos.empty() || pos.size() > 2u) {
        print_help();
        return EXIT_FAILURE;
    }

    const std::filesystem::path& input = pos[0];
    const std::filesystem::path& output = (pos.size() == 2u) ? pos[1] : input;

    aacpacker::Stats st;
    if (!aacpacker::pack_file(input, output, cfg, &st)) {
        return EXIT_FAILURE;
    }

    if (cfg.verbose) {
        const double pct = st.input_bytes
            ? 100.0 * static_cast<double>(st.input_bytes - st.output_bytes) / static_cast<double>(st.input_bytes)
            : 0.0;
        const char* fmt = (st.format == aacpacker::ContainerFormat::adts) ? "ADTS"
                        : (st.format == aacpacker::ContainerFormat::isobmff) ? "ISOBMFF" : "UNKNOWN";
        const std::string fname = input.filename().u8string();
        std::printf("%s [%s]: %llu -> %llu bytes (-%.2f%%) | frames=%llu/%llu shrunk=%llu\n"
                    "  FIL=%.1fKB DP=%.1fKB SFB=%.1fKB TNS=%.1fKB GG=%.1fKB GRP=%.1fKB CW=%.1fKB MS=%.1fKB MP4pad=%lluB SBR=%llu\n",
                    fname.c_str(),
                    fmt,
                    static_cast<unsigned long long>(st.input_bytes),
                    static_cast<unsigned long long>(st.output_bytes),
                    pct,
                    static_cast<unsigned long long>(st.frames_parsed),
                    static_cast<unsigned long long>(st.frames_total),
                    static_cast<unsigned long long>(st.frames_shrunk),
                    static_cast<double>(st.fil_saved_bits) / 8192.0,
                    static_cast<double>(st.dp_saved_bits) / 8192.0,
                    static_cast<double>(st.sfb_saved_bits) / 8192.0,
                    static_cast<double>(st.tns_saved_bits) / 8192.0,
                    static_cast<double>(st.gg_saved_bits) / 8192.0,
                    static_cast<double>(st.group_merge_saved_bits) / 8192.0,
                    static_cast<double>(st.cw_saved_bits) / 8192.0,
                    static_cast<double>(st.ms_saved_bits) / 8192.0,
                    static_cast<unsigned long long>(st.mp4_padding_saved_bytes),
                    static_cast<unsigned long long>(st.sbr_fil_preserved));
    }
    return EXIT_SUCCESS;
}

} // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t** argv) {
    try {
        std::vector<std::filesystem::path> args;
        args.reserve(argc > 1 ? static_cast<std::size_t>(argc - 1) : 0u);
        for (int i = 1; i < argc; ++i) args.emplace_back(argv[i]);
        return run_cli(args);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "Error: %s\n", e.what());
        return EXIT_FAILURE;
    } catch (...) {
        std::fprintf(stderr, "Error: unknown exception\n");
        return EXIT_FAILURE;
    }
}
#else
int main(int argc, char** argv) {
    try {
        std::vector<std::filesystem::path> args;
        args.reserve(argc > 1 ? static_cast<std::size_t>(argc - 1) : 0u);
        for (int i = 1; i < argc; ++i) args.emplace_back(argv[i]);
        return run_cli(args);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "Error: %s\n", e.what());
        return EXIT_FAILURE;
    } catch (...) {
        std::fprintf(stderr, "Error: unknown exception\n");
        return EXIT_FAILURE;
    }
}
#endif
