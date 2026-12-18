#include "aacpacker.hpp"
#include "aac_frame.hpp"
#include "bitstream.hpp"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;
using namespace aacpacker;
using namespace aacpacker::detail;

namespace {

int g_failures = 0;

void expect(bool cond, const char* expr, int line) {
    if (!cond) {
        std::fprintf(stderr, "FAIL line %d: %s\n", line, expr);
        g_failures++;
    }
}

#define EXPECT(x) expect((x), #x, __LINE__)

// builds a valid minimal silent aac-lc raw_data_block (1 sce, max_sfb=0) plus optional id_fil padding
std::vector<uint8_t> make_silent_sce_rdb(std::size_t fil_pad_bytes, bool include_sbr_fil = false) {
    BitWriter bw;
    bw.write(0, 3);    // id_sce
    bw.write(0, 4);    // tag
    bw.write(128, 8);  // global_gain
    bw.write1(0);      // reserved
    bw.write(0, 2);    // only_long
    bw.write1(0);      // window_shape
    bw.write(0, 6);    // max_sfb = 0
    bw.write1(0);      // predictor_present
    bw.write1(0);      // pulse_present
    bw.write1(0);      // tns_present
    bw.write1(0);      // gain_control_present
    if (include_sbr_fil) {
        bw.write(6, 3);    // id_fil
        bw.write(3, 4);    // 3 bytes
        bw.write(0xD0, 8); // ext_sbr_data
        bw.write(0x12, 8);
        bw.write(0x34, 8);
    }
    if (fil_pad_bytes > 0) {
        bw.write(6, 3); // id_fil
        if (fil_pad_bytes >= 15) {
            bw.write(15, 4);
            bw.write(static_cast<uint32_t>(fil_pad_bytes - 14), 8);
        } else {
            bw.write(static_cast<uint32_t>(fil_pad_bytes), 4);
        }
        bw.write(0x10, 8); // ext_fill_data
        for (std::size_t i = 1; i < fil_pad_bytes; ++i) bw.write(0xA5, 8);
    }
    bw.write(7, 3); // id_end
    bw.align_byte();
    return bw.buf;
}

std::vector<uint8_t> wrap_adts_frame(const std::vector<uint8_t>& rdb, int sf_idx, int chan_cfg) {
    const std::size_t len = 7u + rdb.size();
    std::vector<uint8_t> f(len, 0);
    f[0] = 0xFF;
    f[1] = 0xF1; // mpeg4, protection_absent=1
    f[2] = static_cast<uint8_t>((1u << 6u) | (static_cast<unsigned>(sf_idx) << 2u) | ((static_cast<unsigned>(chan_cfg) >> 2u) & 1u));
    f[3] = static_cast<uint8_t>(((static_cast<unsigned>(chan_cfg) & 3u) << 6u) | ((len >> 11u) & 3u));
    f[4] = static_cast<uint8_t>((len >> 3u) & 0xFFu);
    f[5] = static_cast<uint8_t>(((len & 7u) << 5u) | 0x1Fu);
    f[6] = 0xFC;
    std::memcpy(f.data() + 7, rdb.data(), rdb.size());
    return f;
}

void test_bitstream_and_tables() {
    BitWriter bw;
    bw.write(0x5A, 8);
    bw.write(0x3, 2);
    bw.write(0x15, 5);
    bw.write1(1);
    bw.align_byte();

    BitReader br(bw.buf.data(), bw.buf.size());
    EXPECT(br.read(8) == 0x5Au);
    EXPECT(br.read(2) == 0x3u);
    EXPECT(br.read(5) == 0x15u);
    EXPECT(br.read1() == 1u);
    EXPECT(!br.error);

    // verify every scalefactor symbol round-trips through sf_trie
    const auto& ht = huff_tables();
    for (int sym = 0; sym < 121; ++sym) {
        BitWriter sw;
        sw.write(tables::ff_aac_scalefactor_code[sym], static_cast<int>(tables::ff_aac_scalefactor_bits[sym]));
        sw.align_byte();
        BitReader sr(sw.buf.data(), sw.buf.size());
        EXPECT(sr.decode_huff(ht.sf_trie) == sym);
    }
}

void test_frame_pack_and_sbr_preservation() {
    const auto rdb = make_silent_sce_rdb(24, true);
    std::vector<uint8_t> rt;
    EXPECT(roundtrip_raw_data_block(rdb.data(), rdb.size(), 3, rt));
    EXPECT(rt == rdb);

    Config cfg;
    const FrameResult fr = pack_frame(rdb.data(), rdb.size(), 3, cfg);
    EXPECT(fr.parsed);
    EXPECT(fr.shrunk);
    EXPECT(fr.verified);
    EXPECT(fr.sbr_fil_preserved == 1u);
    EXPECT(fr.data.size() < rdb.size());
    EXPECT(verify_frame_equal(rdb.data(), rdb.size(), fr.data.data(), fr.data.size(), 3));

    // idempotence: packing again must not shrink further
    const FrameResult fr2 = pack_frame(fr.data.data(), fr.data.size(), 3, cfg);
    EXPECT(fr2.parsed);
    EXPECT(!fr2.shrunk);
    EXPECT(fr2.data == fr.data);
}

void test_adts_id3_parallel_for_and_on_message() {
    const fs::path dir = fs::temp_directory_path() / "aacpacker_unit_test";
    std::error_code ec;
    fs::create_directories(dir, ec);
    const fs::path in_p = dir / "sample.aac";
    const fs::path out_p = dir / "sample_out.aac";

    // prepend a valid 20-byte id3v2.3 header and append a 128-byte id3v1 tag
    std::vector<uint8_t> file;
    const uint8_t id3v2[20] = {'I','D','3', 3, 0, 0, 0, 0, 0, 10, 0,0,0,0,0,0,0,0,0,0};
    file.insert(file.end(), std::begin(id3v2), std::end(id3v2));
    for (int i = 0; i < 600; ++i) {
        const auto rdb = make_silent_sce_rdb(20, (i % 2) == 0);
        const auto f = wrap_adts_frame(rdb, 3, 1);
        file.insert(file.end(), f.begin(), f.end());
    }
    std::vector<uint8_t> id3v1(128, 0);
    id3v1[0] = 'T'; id3v1[1] = 'A'; id3v1[2] = 'G';
    file.insert(file.end(), id3v1.begin(), id3v1.end());

    {
        std::ofstream o(in_p, std::ios::binary | std::ios::trunc);
        o.write(reinterpret_cast<const char*>(file.data()), static_cast<std::streamsize>(file.size()));
    }

    EXPECT(detect_format(in_p) == ContainerFormat::adts);

    // run with off-thread parallel_for and owner-thread on_message check
    const std::thread::id owner = std::this_thread::get_id();
    std::atomic<int> pf_calls{0};
    std::atomic<int> bad_thread_msgs{0};
    Config cfg;
    cfg.parallel_for = [&](std::size_t n, const std::function<void(std::size_t)>& body) {
        pf_calls++;
        std::thread worker([&]() {
            for (std::size_t i = 0; i < n; ++i) body(i);
        });
        worker.join();
    };
    cfg.on_message = [&](MessageLevel, std::string_view) {
        if (std::this_thread::get_id() != owner) bad_thread_msgs++;
    };

    Stats st;
    EXPECT(pack_file(in_p, out_p, cfg, &st));
    EXPECT(pf_calls.load() >= 1);
    EXPECT(bad_thread_msgs.load() == 0);
    EXPECT(st.format == ContainerFormat::adts);
    EXPECT(st.frames_total == 600u);
    EXPECT(st.frames_shrunk == 600u);
    EXPECT(st.output_bytes < st.input_bytes);
    EXPECT(verify_equal(in_p, out_p));

    // verify corrupt/truncated inputs fail cleanly without creating output
    const fs::path bad_p = dir / "truncated.aac";
    const fs::path bad_out = dir / "truncated_out.aac";
    fs::remove(bad_out, ec);
    {
        std::ofstream o(bad_p, std::ios::binary | std::ios::trunc);
        o.write(reinterpret_cast<const char*>(file.data()), 35);
    }
    int msg_count = 0;
    Config cfg_bad;
    cfg_bad.on_message = [&](MessageLevel, std::string_view) {
        EXPECT(std::this_thread::get_id() == owner);
        msg_count++;
    };
    EXPECT(!pack_file(bad_p, bad_out, cfg_bad));
    EXPECT(msg_count >= 1);
    EXPECT(!fs::exists(bad_out));

    // verify random junk fails cleanly
    const fs::path junk_p = dir / "junk.bin";
    {
        std::ofstream o(junk_p, std::ios::binary | std::ios::trunc);
        const char junk[] = "not an aac or mp4 file at all";
        o.write(junk, sizeof(junk));
    }
    EXPECT(detect_format(junk_p) == ContainerFormat::unknown);
    EXPECT(!pack_file(junk_p, bad_out, cfg_bad));

    fs::remove_all(dir, ec);
}

void test_corrupt_mp4_boxes_fail_cleanly() {
    const fs::path dir = fs::temp_directory_path() / "aacpacker_mp4_bad";
    std::error_code ec;
    fs::create_directories(dir, ec);
    const fs::path bad_p = dir / "bad.mp4";
    const fs::path out_p = dir / "bad_out.mp4";

    // ftyp + moov claiming 2^32-1 size (overflow check)
    const uint8_t bad_mp4[] = {
        0,0,0,12,'f','t','y','p','i','s','o','m',
        0,0,0,1,'m','o','o','v', 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF
    };
    {
        std::ofstream o(bad_p, std::ios::binary | std::ios::trunc);
        o.write(reinterpret_cast<const char*>(bad_mp4), sizeof(bad_mp4));
    }
    Config cfg;
    cfg.on_message = [](MessageLevel, std::string_view) {};
    EXPECT(detect_format(bad_p) == ContainerFormat::isobmff);
    EXPECT(!pack_file(bad_p, out_p, cfg));
    EXPECT(!fs::exists(out_p));

    fs::remove_all(dir, ec);
}

} // namespace

int main() {
    test_bitstream_and_tables();
    test_frame_pack_and_sbr_preservation();
    test_adts_id3_parallel_for_and_on_message();
    test_corrupt_mp4_boxes_fail_cleanly();
    if (g_failures == 0) {
        std::printf("All aacpacker unit tests passed.\n");
        return EXIT_SUCCESS;
    }
    std::fprintf(stderr, "%d test(s) failed.\n", g_failures);
    return EXIT_FAILURE;
}
