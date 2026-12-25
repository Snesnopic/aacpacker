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

#ifndef _WIN32
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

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

// builds a valid minimal silent aac-lc raw_data_block (1 sce, max_sfb=0) plus optional id_fil/dse
std::vector<uint8_t> make_silent_sce_rdb(std::size_t fil_pad_bytes,
                                         bool include_sbr_fil = false,
                                         const std::vector<uint8_t>* dse_payload = nullptr,
                                         bool dse_align = false) {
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
    if (dse_payload) {
        bw.write(4, 3); // id_dse
        bw.write(0, 4); // tag
        bw.write1(dse_align ? 1u : 0u);
        const std::size_t n = dse_payload->size();
        if (n >= 255u) {
            bw.write(255, 8);
            bw.write(static_cast<uint32_t>(n - 255u), 8);
        } else {
            bw.write(static_cast<uint32_t>(n), 8);
        }
        if (dse_align) bw.align_byte();
        for (uint8_t b : *dse_payload) bw.write(b, 8);
    }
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

// builds a valid sce with 1 spectral band (cb=1, nonzero coeff, sf != global_gain) + 1 pns band (cb=13)
std::vector<uint8_t> make_pns_sce_rdb(uint8_t global_gain, int sf_band0, int noise_9bit) {
    BitWriter bw;
    bw.write(0, 3);             // id_sce
    bw.write(0, 4);             // tag
    bw.write(global_gain, 8);   // global_gain
    bw.write1(0);               // reserved
    bw.write(0, 2);             // only_long
    bw.write1(0);               // window_shape
    bw.write(2, 6);             // max_sfb = 2 (band 0: cb=1, band 1: cb=13 pns)
    bw.write1(0);               // predictor_present
    // section_data: cb=1 len=1, cb=13 len=1
    bw.write(1, 4); bw.write(1, 5);
    bw.write(13, 4); bw.write(1, 5);
    // scale_factor_data: band 0 delta = sf_band0 - global_gain, band 1 noise 9-bit
    const int sym = (sf_band0 - static_cast<int>(global_gain)) + 60;
    bw.write(tables::ff_aac_scalefactor_code[sym], static_cast<int>(tables::ff_aac_scalefactor_bits[sym]));
    bw.write(static_cast<uint32_t>(noise_9bit), 9);
    bw.write1(0); // pulse
    bw.write1(0); // tns
    bw.write1(0); // gain_control
    // spectral_data for band 0 at sf_idx=3 (48kHz, width=4): 1 quad (1, 0, 0, 0) in cb=1
    const int qidx = (1 + 1) * 27 + (0 + 1) * 9 + (0 + 1) * 3 + (0 + 1);
    bw.write(tables::ff_aac_spectral_codes[0][qidx], static_cast<int>(tables::ff_aac_spectral_bits[0][qidx]));
    bw.write(7, 3); // id_end
    bw.align_byte();
    return bw.buf;
}

// builds a stereo cpe with common_window=1 and optional id_fil padding (tests both reg1=192 and reg2=128)
std::vector<uint8_t> make_stereo_cpe_rdb(std::size_t fil_pad_bytes, bool long_payload) {
    BitWriter bw;
    bw.write(1, 3);   // id_cpe
    bw.write(0, 4);   // tag
    bw.write1(1);     // common_window = 1
    bw.write1(0);     // reserved
    bw.write(0, 2);   // only_long
    bw.write1(0);     // window_shape
    const int msfb = long_payload ? 20 : 0;
    bw.write(static_cast<uint32_t>(msfb), 6); // max_sfb
    bw.write1(0);     // predictor_present
    bw.write(0, 2);   // ms_mask_present = 0
    for (int ch = 0; ch < 2; ++ch) {
        bw.write(140, 8); // global_gain
        if (msfb > 0) {
            bw.write(1, 4);
            bw.write(static_cast<uint32_t>(msfb), 5);
            for (int s = 0; s < msfb; ++s) {
                bw.write(tables::ff_aac_scalefactor_code[60], static_cast<int>(tables::ff_aac_scalefactor_bits[60]));
            }
        }
        bw.write1(0); // pulse
        bw.write1(0); // tns
        bw.write1(0); // gain_control
        if (msfb > 0) {
            const int total_bins = static_cast<int>(tables::ff_swb_offset_1024[3][msfb]);
            const int qidx = (1 + 1) * 27 + (0 + 1) * 9 + (0 + 1) * 3 + (0 + 1);
            for (int i = 0; i < total_bins; i += 4) {
                bw.write(tables::ff_aac_spectral_codes[0][qidx], static_cast<int>(tables::ff_aac_spectral_bits[0][qidx]));
            }
        }
    }
    if (fil_pad_bytes > 0) {
        bw.write(6, 3);
        if (fil_pad_bytes >= 15) {
            bw.write(15, 4);
            bw.write(static_cast<uint32_t>(fil_pad_bytes - 14), 8);
        } else {
            bw.write(static_cast<uint32_t>(fil_pad_bytes), 4);
        }
        bw.write(0x10, 8);
        for (std::size_t i = 1; i < fil_pad_bytes; ++i) bw.write(0xA5, 8);
    }
    bw.write(7, 3);
    bw.align_byte();
    return bw.buf;
}

std::vector<uint8_t> wrap_adts_frame(const std::vector<uint8_t>& rdb, int sf_idx, int chan_cfg,
                                     bool with_crc = false, uint16_t crc_xor = 0) {
    const std::size_t hdr_len = with_crc ? 9u : 7u;
    const std::size_t len = hdr_len + rdb.size();
    std::vector<uint8_t> f(len, 0);
    f[0] = 0xFF;
    f[1] = with_crc ? 0xF0u : 0xF1u;
    f[2] = static_cast<uint8_t>((1u << 6u) | (static_cast<unsigned>(sf_idx) << 2u) | ((static_cast<unsigned>(chan_cfg) >> 2u) & 1u));
    f[3] = static_cast<uint8_t>(((static_cast<unsigned>(chan_cfg) & 3u) << 6u) | ((len >> 11u) & 3u));
    f[4] = static_cast<uint8_t>((len >> 3u) & 0xFFu);
    f[5] = static_cast<uint8_t>(((len & 7u) << 5u) | 0x1Fu);
    f[6] = 0xFC;
    if (with_crc) {
        uint16_t crc = 0;
        const bool ok = compute_adts_crc16(f.data(), rdb.data(), rdb.size(), sf_idx, crc);
        EXPECT(ok);
        crc ^= crc_xor;
        f[7] = static_cast<uint8_t>((crc >> 8u) & 0xFFu);
        f[8] = static_cast<uint8_t>(crc & 0xFFu);
    }
    std::memcpy(f.data() + hdr_len, rdb.data(), rdb.size());
    return f;
}

std::vector<uint8_t> make_box(const char (&tag)[5], const std::vector<uint8_t>& payload, bool largesize = false) {
    const std::size_t hsz = largesize ? 16u : 8u;
    const uint64_t total = hsz + payload.size();
    std::vector<uint8_t> b(static_cast<std::size_t>(total), 0);
    if (largesize) {
        write_be32(b.data(), 1u);
        std::memcpy(b.data() + 4, tag, 4);
        write_be64(b.data() + 8, total);
    } else {
        write_be32(b.data(), static_cast<uint32_t>(total));
        std::memcpy(b.data() + 4, tag, 4);
    }
    if (!payload.empty()) std::memcpy(b.data() + hsz, payload.data(), payload.size());
    return b;
}

void append_vec(std::vector<uint8_t>& dst, const std::vector<uint8_t>& src) {
    dst.insert(dst.end(), src.begin(), src.end());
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

    const FrameResult fr2 = pack_frame(fr.data.data(), fr.data.size(), 3, cfg);
    EXPECT(fr2.parsed);
    EXPECT(!fr2.shrunk);
    EXPECT(fr2.data == fr.data);
}

void test_dse_and_pns_global_gain() {
    // pns + global_gain alignment: sf_band0=135 != global_gain=120 -> delta=+15 shrinks to delta=0
    const auto pns_rdb = make_pns_sce_rdb(120, 135, 256);
    std::vector<uint8_t> rt;
    EXPECT(roundtrip_raw_data_block(pns_rdb.data(), pns_rdb.size(), 3, rt));
    EXPECT(rt == pns_rdb);

    Config cfg;
    const FrameResult fr = pack_frame(pns_rdb.data(), pns_rdb.size(), 3, cfg);
    EXPECT(fr.parsed);
    EXPECT(fr.gg_saved_bits > 0u);
    EXPECT(fr.verified);
    EXPECT(verify_frame_equal(pns_rdb.data(), pns_rdb.size(), fr.data.data(), fr.data.size(), 3));

    // dse preservation (both aligned and unaligned, including escape length >= 255)
    std::vector<uint8_t> dse_big(260);
    for (std::size_t i = 0; i < dse_big.size(); ++i) dse_big[i] = static_cast<uint8_t>((i * 37u) & 0xFFu);
    for (bool align : {false, true}) {
        const auto dse_rdb = make_silent_sce_rdb(18, false, &dse_big, align);
        EXPECT(roundtrip_raw_data_block(dse_rdb.data(), dse_rdb.size(), 3, rt));
        EXPECT(rt == dse_rdb);
        const FrameResult dfr = pack_frame(dse_rdb.data(), dse_rdb.size(), 3, cfg);
        EXPECT(dfr.parsed);
        EXPECT(dfr.shrunk);
        EXPECT(dfr.verified);
        EXPECT(verify_frame_equal(dse_rdb.data(), dse_rdb.size(), dfr.data.data(), dfr.data.size(), 3));
    }
}

void test_adts_crc16_recompute_and_strip() {
    const fs::path dir = fs::temp_directory_path() / "aacpacker_crc_test";
    std::error_code ec;
    fs::create_directories(dir, ec);
    const fs::path in_p = dir / "crc.aac";
    const fs::path keep_p = dir / "crc_keep.aac";
    const fs::path strip_p = dir / "crc_strip.aac";

    std::vector<uint8_t> dse_data = {'A', 'A', 'C', 'P', 0x42, 0x99};
    const auto f_sce = wrap_adts_frame(make_silent_sce_rdb(20, false, &dse_data, true), 3, 1, true, 0);
    const auto f_cpe_short = wrap_adts_frame(make_stereo_cpe_rdb(20, false), 3, 2, true, 0);
    const auto f_cpe_long = wrap_adts_frame(make_stereo_cpe_rdb(20, true), 3, 2, true, 0);
    // intentionally corrupted crc frame: keep_crc must leave it untouched verbatim
    const auto f_bad_crc = wrap_adts_frame(make_silent_sce_rdb(20), 3, 1, true, 0x0001u);

    std::vector<uint8_t> all;
    append_vec(all, f_sce);
    append_vec(all, f_cpe_short);
    append_vec(all, f_cpe_long);
    append_vec(all, f_bad_crc);
    {
        std::ofstream o(in_p, std::ios::binary | std::ios::trunc);
        o.write(reinterpret_cast<const char*>(all.data()), static_cast<std::streamsize>(all.size()));
    }

    // keep_crc = true: 3 valid frames shrink with recomputed valid crc, 1 bad-crc frame stays verbatim
    Config cfg_keep;
    cfg_keep.keep_crc = true;
    Stats st_keep;
    EXPECT(pack_file(in_p, keep_p, cfg_keep, &st_keep));
    EXPECT(st_keep.frames_total == 4u);
    EXPECT(st_keep.frames_shrunk == 3u);
    EXPECT(st_keep.frames_skipped == 1u);
    EXPECT(st_keep.output_bytes < st_keep.input_bytes);
    EXPECT(verify_equal(in_p, keep_p));

    // verify every rewritten frame kept protection_absent == 0 and carries a valid recomputed crc
    std::ifstream ik(keep_p, std::ios::binary);
    std::vector<uint8_t> kd((std::istreambuf_iterator<char>(ik)), std::istreambuf_iterator<char>());
    std::size_t pos = 0;
    int idx = 0;
    while (pos < kd.size()) {
        EXPECT((kd[pos + 1] & 1u) == 0u);
        const std::size_t flen = (static_cast<std::size_t>(kd[pos + 3] & 3u) << 11u) |
                                 (static_cast<std::size_t>(kd[pos + 4]) << 3u) |
                                 static_cast<std::size_t>(kd[pos + 5] >> 5u);
        if (idx < 3) {
            uint16_t calc = 0;
            EXPECT(compute_adts_crc16(kd.data() + pos, kd.data() + pos + 9, flen - 9, 3, calc));
            EXPECT(calc == read_be16(kd.data() + pos + 7));
        } else {
            EXPECT(flen == f_bad_crc.size());
            EXPECT(std::memcmp(kd.data() + pos, f_bad_crc.data(), flen) == 0);
        }
        pos += flen;
        idx++;
    }
    EXPECT(idx == 4);

    // keep_crc = false (--strip-crc): all 4 frames shrink and drop 2-byte crc
    Config cfg_strip;
    cfg_strip.keep_crc = false;
    Stats st_strip;
    EXPECT(pack_file(in_p, strip_p, cfg_strip, &st_strip));
    EXPECT(st_strip.frames_shrunk == 4u);
    EXPECT(st_strip.output_bytes < st_keep.output_bytes);
    EXPECT(verify_equal(in_p, strip_p));

    fs::remove_all(dir, ec);
}

void test_adts_multi_rdb_passthrough() {
    const fs::path dir = fs::temp_directory_path() / "aacpacker_multirdb";
    std::error_code ec;
    fs::create_directories(dir, ec);
    const fs::path in_p = dir / "multi.aac";
    const fs::path out_p = dir / "multi_out.aac";

    const auto r1 = make_silent_sce_rdb(10);
    const auto r2 = make_silent_sce_rdb(10);
    std::vector<uint8_t> combined;
    append_vec(combined, r1);
    append_vec(combined, r2);
    auto frame = wrap_adts_frame(combined, 3, 1, false);
    frame[6] = static_cast<uint8_t>((frame[6] & 0xFCu) | 1u); // num_rdb = 1 (2 blocks)
    {
        std::ofstream o(in_p, std::ios::binary | std::ios::trunc);
        o.write(reinterpret_cast<const char*>(frame.data()), static_cast<std::streamsize>(frame.size()));
    }
    Stats st;
    EXPECT(pack_file(in_p, out_p, Config{}, &st));
    EXPECT(st.frames_skipped == 1u);
    EXPECT(st.output_bytes == st.input_bytes);
    EXPECT(verify_equal(in_p, out_p));
    fs::remove_all(dir, ec);
}

void test_isobmff_co64_largesize_and_inplace() {
    const fs::path dir = fs::temp_directory_path() / "aacpacker_co64_test";
    std::error_code ec;
    fs::create_directories(dir, ec);
    const fs::path in_p = dir / "co64_test.m4a";
    const fs::path out_p = dir / "co64_out.m4a";

    // build 4 real aac-lc samples (each with 20B id_fil padding)
    std::vector<std::vector<uint8_t>> samples;
    std::vector<uint8_t> mdat_payload;
    for (int i = 0; i < 4; ++i) {
        samples.push_back(make_silent_sce_rdb(20));
        append_vec(mdat_payload, samples.back());
    }

    // ftyp box
    const auto ftyp = make_box("ftyp", {'M','4','A',' ', 0,0,0,0, 'M','4','A',' ','i','s','o','m'});
    // largesize (16-byte header) mdat placed right after ftyp
    const auto mdat = make_box("mdat", mdat_payload, true);
    const uint64_t chunk_off = ftyp.size() + 16u;

    // minimal esds with AudioSpecificConfig = 0x11 0x88 (AOT=2, sf_idx=3 48kHz, ch=1, frameLen=0)
    const std::vector<uint8_t> esds_p = {
        0,0,0,0, // fullbox version+flags
        0x03, 0x19, 0x00, 0x01, 0x00,
        0x04, 0x11, 0x40, 0x15, 0,0,0, 0,0,0,0, 0,0,0,0,
        0x05, 0x02, 0x11, 0x88,
        0x06, 0x01, 0x02
    };
    const auto esds = make_box("esds", esds_p);
    std::vector<uint8_t> mp4a_p(28, 0); // 36 - 8 header = 28 bytes v0 sound entry
    mp4a_p[7] = 1; // data_reference_index = 1
    append_vec(mp4a_p, esds);
    const auto mp4a = make_box("mp4a", mp4a_p);

    std::vector<uint8_t> stsd_p(8, 0);
    write_be32(stsd_p.data() + 4, 1u);
    append_vec(stsd_p, mp4a);
    const auto stsd = make_box("stsd", stsd_p);

    std::vector<uint8_t> stsz_p(12 + 4 * samples.size(), 0);
    write_be32(stsz_p.data() + 8, static_cast<uint32_t>(samples.size()));
    for (std::size_t i = 0; i < samples.size(); ++i) {
        write_be32(stsz_p.data() + 12 + i * 4u, static_cast<uint32_t>(samples[i].size()));
    }
    const auto stsz = make_box("stsz", stsz_p);

    std::vector<uint8_t> stsc_p(20, 0);
    write_be32(stsc_p.data() + 4, 1u); // 1 entry
    write_be32(stsc_p.data() + 8, 1u); // first_chunk = 1
    write_be32(stsc_p.data() + 12, static_cast<uint32_t>(samples.size()));
    write_be32(stsc_p.data() + 16, 1u);
    const auto stsc = make_box("stsc", stsc_p);

    std::vector<uint8_t> co64_p(16, 0);
    write_be32(co64_p.data() + 4, 1u); // 1 chunk
    write_be64(co64_p.data() + 8, chunk_off);
    const auto co64 = make_box("co64", co64_p);

    std::vector<uint8_t> stbl_p;
    append_vec(stbl_p, stsd);
    append_vec(stbl_p, stsz);
    append_vec(stbl_p, stsc);
    append_vec(stbl_p, co64);
    const auto stbl = make_box("stbl", stbl_p);
    const auto minf = make_box("minf", stbl);
    const auto mdia = make_box("mdia", minf);
    const auto trak = make_box("trak", mdia);

    // nested moov/udta/meta/free padding (100 bytes)
    std::vector<uint8_t> meta_p(4, 0); // fullbox version+flags = 0
    append_vec(meta_p, make_box("free", std::vector<uint8_t>(100, 0)));
    const auto udta = make_box("udta", make_box("meta", meta_p));

    std::vector<uint8_t> moov_p;
    append_vec(moov_p, trak);
    append_vec(moov_p, udta);
    const auto moov = make_box("moov", moov_p);

    std::vector<uint8_t> file;
    append_vec(file, ftyp);
    append_vec(file, mdat);
    append_vec(file, moov);
    {
        std::ofstream o(in_p, std::ios::binary | std::ios::trunc);
        o.write(reinterpret_cast<const char*>(file.data()), static_cast<std::streamsize>(file.size()));
    }

    EXPECT(detect_format(in_p) == ContainerFormat::isobmff);
    Stats st;
    EXPECT(pack_file(in_p, out_p, Config{}, &st));
    EXPECT(st.format == ContainerFormat::isobmff);
    EXPECT(st.aac_tracks == 1u);
    EXPECT(st.frames_shrunk == 4u);
    EXPECT(st.mp4_padding_saved_bytes == 108u);
    EXPECT(st.output_bytes < st.input_bytes);
    EXPECT(verify_equal(in_p, out_p));

    // idempotence + atomic in-place repack
    const fs::path inplace_p = dir / "inplace_co64.m4a";
    fs::copy_file(in_p, inplace_p, fs::copy_options::overwrite_existing, ec);
    EXPECT(pack_file(inplace_p, inplace_p, Config{}));
    EXPECT(verify_equal(in_p, inplace_p));
    EXPECT(fs::file_size(inplace_p) == st.output_bytes);

    // fragmented mp4 (moof) refused cleanly
    const fs::path frag_p = dir / "frag.mp4";
    const fs::path frag_out = dir / "frag_out.mp4";
    std::vector<uint8_t> frag = file;
    append_vec(frag, make_box("moof", std::vector<uint8_t>(16, 0)));
    {
        std::ofstream o(frag_p, std::ios::binary | std::ios::trunc);
        o.write(reinterpret_cast<const char*>(frag.data()), static_cast<std::streamsize>(frag.size()));
    }
    Config silent;
    silent.on_message = [](MessageLevel, std::string_view) {};
    EXPECT(!pack_file(frag_p, frag_out, silent));
    EXPECT(!fs::exists(frag_out));

    // leading free box followed by unrecognized box must stay detectable as isobmff
    const fs::path lead_p = dir / "lead_free.mp4";
    const fs::path lead_out = dir / "lead_free_out.mp4";
    const auto lead_free = make_box("free", std::vector<uint8_t>(16, 0));
    const auto unk_box = make_box("xxxx", std::vector<uint8_t>(4, 0));
    const uint64_t lead_chunk_off = lead_free.size() + unk_box.size() + 16u;
    std::vector<uint8_t> lead_co64_p(16, 0);
    write_be32(lead_co64_p.data() + 4, 1u);
    write_be64(lead_co64_p.data() + 8, lead_chunk_off);
    std::vector<uint8_t> lead_stbl_p;
    append_vec(lead_stbl_p, stsd);
    append_vec(lead_stbl_p, stsz);
    append_vec(lead_stbl_p, stsc);
    append_vec(lead_stbl_p, make_box("co64", lead_co64_p));
    std::vector<uint8_t> lead_moov_p;
    append_vec(lead_moov_p, make_box("trak", make_box("mdia", make_box("minf", make_box("stbl", lead_stbl_p)))));
    append_vec(lead_moov_p, udta);
    std::vector<uint8_t> lead_file;
    append_vec(lead_file, lead_free);
    append_vec(lead_file, unk_box);
    append_vec(lead_file, mdat);
    append_vec(lead_file, make_box("moov", lead_moov_p));
    {
        std::ofstream o(lead_p, std::ios::binary | std::ios::trunc);
        o.write(reinterpret_cast<const char*>(lead_file.data()), static_cast<std::streamsize>(lead_file.size()));
    }
    EXPECT(detect_format(lead_p) == ContainerFormat::isobmff);
    EXPECT(pack_file(lead_p, lead_out, Config{}));
    EXPECT(detect_format(lead_out) == ContainerFormat::isobmff);
    EXPECT(verify_equal(lead_p, lead_out));

    fs::remove_all(dir, ec);
}

void test_adts_id3_parallel_for_and_on_message() {
    const fs::path dir = fs::temp_directory_path() / "aacpacker_unit_test";
    std::error_code ec;
    fs::create_directories(dir, ec);
    const fs::path in_p = dir / fs::u8path("caf\xC3\xA9.aac");
    const fs::path out_p = dir / fs::u8path("caf\xC3\xA9_out.aac");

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

    // atomic in-place on unicode path
    const fs::path inplace_p = dir / fs::u8path("caf\xC3\xA9_inplace.aac");
    fs::copy_file(in_p, inplace_p, fs::copy_options::overwrite_existing, ec);
    EXPECT(pack_file(inplace_p, inplace_p, cfg));
    EXPECT(verify_equal(in_p, inplace_p));
    EXPECT(fs::file_size(inplace_p) == st.output_bytes);

    // corrupt/truncated input fails cleanly without creating output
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

    // random junk fails cleanly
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

void test_pulse_data_and_verifier() {
    auto build_pulse_sce = [](uint8_t band0_cb, int sf_band0, std::size_t fil_pad_bytes) {
        BitWriter bw;
        bw.write(0, 3);    // id_sce
        bw.write(0, 4);    // tag
        bw.write(128, 8);  // global_gain
        bw.write1(0);      // reserved
        bw.write(0, 2);    // only_long
        bw.write1(0);      // window_shape
        bw.write(2, 6);    // max_sfb = 2
        bw.write1(0);      // predictor_present
        // section_data: band 0 = band0_cb (len 1), band 1 = cb 1 (len 1)
        bw.write(band0_cb, 4); bw.write(1, 5);
        bw.write(1, 4);        bw.write(1, 5);
        // scale_factor_data
        int cur_sf = 128;
        if (band0_cb != 0u) {
            const int d0 = (sf_band0 - cur_sf) + 60;
            bw.write(tables::ff_aac_scalefactor_code[d0], static_cast<int>(tables::ff_aac_scalefactor_bits[d0]));
            cur_sf = sf_band0;
        }
        const int d1 = (128 - cur_sf) + 60;
        bw.write(tables::ff_aac_scalefactor_code[d1], static_cast<int>(tables::ff_aac_scalefactor_bits[d1]));
        // pulse_data: 1 pulse in swb 0, offset 0, amp 5
        bw.write1(1);
        bw.write(0, 2); // num_pulse - 1 = 0
        bw.write(0, 6); // pulse_start_sfb = 0
        bw.write(0, 5); // offset = 0 (bin 0, inside band 0)
        bw.write(5, 4); // amp = 5
        bw.write1(0);   // tns
        bw.write1(0);   // gain_control
        // spectral_data (sf_idx=3, band 0 width=4, band 1 width=4)
        const int zero_q = 1 * 27 + 1 * 9 + 1 * 3 + 1;
        const int nz_q = 2 * 27 + 1 * 9 + 1 * 3 + 1;
        if (band0_cb != 0u) {
            bw.write(tables::ff_aac_spectral_codes[0][zero_q], static_cast<int>(tables::ff_aac_spectral_bits[0][zero_q]));
        }
        bw.write(tables::ff_aac_spectral_codes[0][nz_q], static_cast<int>(tables::ff_aac_spectral_bits[0][nz_q]));
        if (fil_pad_bytes > 0) {
            bw.write(6, 3);
            bw.write(15, 4);
            bw.write(static_cast<uint32_t>(fil_pad_bytes - 14), 8);
            bw.write(0x10, 8);
            for (std::size_t i = 1; i < fil_pad_bytes; ++i) bw.write(0xA5, 8);
        }
        bw.write(7, 3);
        bw.align_byte();
        return bw.buf;
    };

    const auto orig = build_pulse_sce(1, 140, 20);
    const auto zeroed_band0 = build_pulse_sce(0, 140, 0);
    const auto wrong_sf_band0 = build_pulse_sce(1, 128, 0);

    // verifier must reject dropping a pulse-hit band or changing its scalefactor
    EXPECT(!verify_frame_equal(orig.data(), orig.size(), zeroed_band0.data(), zeroed_band0.size(), 3));
    EXPECT(!verify_frame_equal(orig.data(), orig.size(), wrong_sf_band0.data(), wrong_sf_band0.size(), 3));

    // pack_frame strips trailing id_fil padding but leaves the pulse-bearing sce untouched
    const auto fr = pack_frame(orig.data(), orig.size(), 3, Config{});
    EXPECT(fr.parsed);
    EXPECT(fr.shrunk);
    EXPECT(fr.verified);
    EXPECT(fr.dp_saved_bits == 0u);
    EXPECT(fr.gg_saved_bits == 0u);
    EXPECT(verify_frame_equal(orig.data(), orig.size(), fr.data.data(), fr.data.size(), 3));
    const auto expected_clean = build_pulse_sce(1, 140, 0);
    EXPECT(fr.data == expected_clean);
}

void test_is_ms_mask_present_and_verifier() {
    auto build_cpe = [](uint8_t ms_mode, bool with_is) {
        BitWriter bw;
        bw.write(1, 3);  // id_cpe
        bw.write(0, 4);  // tag
        bw.write1(1);    // common_window = 1
        bw.write1(0);    // reserved
        bw.write(0, 2);  // only_long
        bw.write1(0);    // window_shape
        bw.write(16, 6); // max_sfb = 16 (wide enough that mode 1 -> 2 saves >= 2 bytes)
        bw.write1(0);    // predictor_present
        bw.write(ms_mode, 2);
        if (ms_mode == 1u) {
            for (int sfb = 0; sfb < 16; ++sfb) bw.write1(1);
        }
        const int nz_q = 2 * 27 + 1 * 9 + 1 * 3 + 1;
        for (int ch = 0; ch < 2; ++ch) {
            bw.write(140, 8); // global_gain
            if (ch == 1 && with_is) {
                // band 0..14: cb=1 (15 bands), band 15: cb=15 (intensity stereo, 1 band)
                bw.write(1, 4);  bw.write(15, 5);
                bw.write(15, 4); bw.write(1, 5);
            } else {
                bw.write(1, 4);  bw.write(16, 5);
            }
            for (int sfb = 0; sfb < 16; ++sfb) {
                bw.write(tables::ff_aac_scalefactor_code[60], static_cast<int>(tables::ff_aac_scalefactor_bits[60]));
            }
            bw.write1(0); // pulse
            bw.write1(0); // tns
            bw.write1(0); // gain_control
            const int spectral_bands = (ch == 1 && with_is) ? 15 : 16;
            const int total_bins = static_cast<int>(tables::ff_swb_offset_1024[3][spectral_bands]);
            for (int i = 0; i < total_bins; i += 4) {
                bw.write(tables::ff_aac_spectral_codes[0][nz_q], static_cast<int>(tables::ff_aac_spectral_bits[0][nz_q]));
            }
        }
        bw.write(7, 3);
        bw.align_byte();
        return bw.buf;
    };

    const auto is_mode1 = build_cpe(1, true);
    const auto is_mode2 = build_cpe(2, true);
    // verifier must not treat ms_mask_present 1 and 2 as equal when intensity stereo is present
    EXPECT(!verify_frame_equal(is_mode1.data(), is_mode1.size(), is_mode2.data(), is_mode2.size(), 3));

    const auto fr_is = pack_frame(is_mode1.data(), is_mode1.size(), 3, Config{});
    EXPECT(fr_is.parsed);
    EXPECT(fr_is.ms_saved_bits == 0u);
    EXPECT(verify_frame_equal(is_mode1.data(), is_mode1.size(), fr_is.data.data(), fr_is.data.size(), 3));

    // without intensity stereo, ms_mask_present 1 -> 2 is still allowed and verified
    const auto no_is_mode1 = build_cpe(1, false);
    const auto fr_no_is = pack_frame(no_is_mode1.data(), no_is_mode1.size(), 3, Config{});
    EXPECT(fr_no_is.parsed);
    EXPECT(fr_no_is.ms_saved_bits > 0u);
    EXPECT(fr_no_is.shrunk);
    EXPECT(verify_frame_equal(no_is_mode1.data(), no_is_mode1.size(), fr_no_is.data.data(), fr_no_is.data.size(), 3));
}

void test_isobmff_iloc_hint_verifier_and_inplace_metadata() {
    const fs::path dir = fs::temp_directory_path() / "aacpacker_review_regs";
    std::error_code ec;
    fs::create_directories(dir, ec);

    auto put_be16 = [](uint8_t* p, uint16_t v) {
        p[0] = static_cast<uint8_t>((v >> 8u) & 0xFFu);
        p[1] = static_cast<uint8_t>(v & 0xFFu);
    };
    auto make_full = [](const char (&tag)[5], uint32_t vf, const std::vector<uint8_t>& body) {
        std::vector<uint8_t> p(4, 0);
        write_be32(p.data(), vf);
        append_vec(p, body);
        return make_box(tag, p);
    };

    // helper to build a minimal valid m4a with optional trailing mdat gap, top meta/iloc, moov meta/iloc, or hint track
    auto build_m4a = [&](bool with_top_iloc, bool with_moov_iloc, bool with_hint,
                         std::size_t fil_pad, const std::vector<uint8_t>& extra_mdat_tail) {
        const auto ftyp = make_box("ftyp", {'M','4','A',' ', 0,0,0,0, 'M','4','A',' ','i','s','o','m'});
        const auto free_top = make_box("free", std::vector<uint8_t>(16, 0));
        const auto s0 = make_silent_sce_rdb(fil_pad, false);
        const auto s1 = make_silent_sce_rdb(fil_pad, false);

        std::vector<uint8_t> mdat_p;
        append_vec(mdat_p, s0);
        append_vec(mdat_p, s1);
        const uint64_t hint_rel = mdat_p.size();
        const std::vector<uint8_t> hint_samp(16, 0x55);
        if (with_hint) append_vec(mdat_p, hint_samp);
        const uint64_t tail_rel = mdat_p.size();
        append_vec(mdat_p, extra_mdat_tail);
        const auto mdat = make_box("mdat", mdat_p);
        const uint64_t mdat_data_off = ftyp.size() + free_top.size() + 8u;

        // esds (aac-lc 48khz mono)
        const std::vector<uint8_t> esds_p = {
            0,0,0,0, 0x03, 0x19, 0x00,0x01, 0x00,
            0x04, 0x11, 0x40, 0x15, 0,0,0, 0,0,0,0, 0,0,0,0,
            0x05, 0x02, 0x11, 0x88, 0x06, 0x01, 0x02
        };
        std::vector<uint8_t> mp4a_p(28, 0);
        put_be16(mp4a_p.data() + 6, 1u);
        put_be16(mp4a_p.data() + 16, 1u);
        put_be16(mp4a_p.data() + 18, 16u);
        write_be32(mp4a_p.data() + 24, 48000u << 16u);
        append_vec(mp4a_p, make_box("esds", esds_p));
        std::vector<uint8_t> stsd_p(8, 0);
        write_be32(stsd_p.data() + 4, 1u);
        append_vec(stsd_p, make_box("mp4a", mp4a_p));

        std::vector<uint8_t> stsz_p(12 + 8, 0);
        write_be32(stsz_p.data() + 8, 2u);
        write_be32(stsz_p.data() + 12, static_cast<uint32_t>(s0.size()));
        write_be32(stsz_p.data() + 16, static_cast<uint32_t>(s1.size()));

        std::vector<uint8_t> stsc_p(20, 0);
        write_be32(stsc_p.data() + 4, 1u);
        write_be32(stsc_p.data() + 8, 1u);
        write_be32(stsc_p.data() + 12, 2u);
        write_be32(stsc_p.data() + 16, 1u);

        std::vector<uint8_t> stco_p(12, 0);
        write_be32(stco_p.data() + 4, 1u);
        write_be32(stco_p.data() + 8, static_cast<uint32_t>(mdat_data_off));

        std::vector<uint8_t> stbl_p;
        append_vec(stbl_p, make_box("stsd", stsd_p));
        append_vec(stbl_p, make_box("stsz", stsz_p));
        append_vec(stbl_p, make_box("stsc", stsc_p));
        append_vec(stbl_p, make_box("stco", stco_p));

        std::vector<uint8_t> hdlr_soun(21, 0);
        std::memcpy(hdlr_soun.data() + 4, "soun", 4);
        std::vector<uint8_t> mdia_p;
        append_vec(mdia_p, make_full("hdlr", 0, hdlr_soun));
        append_vec(mdia_p, make_box("minf", make_box("stbl", stbl_p)));
        const auto trak_soun = make_box("trak", make_box("mdia", mdia_p));

        std::vector<uint8_t> moov_p;
        append_vec(moov_p, trak_soun);
        if (with_hint) {
            std::vector<uint8_t> h_stsd_p(8, 0);
            write_be32(h_stsd_p.data() + 4, 1u);
            append_vec(h_stsd_p, make_box("rtp ", std::vector<uint8_t>(16, 0)));
            std::vector<uint8_t> h_stsz_p(16, 0);
            write_be32(h_stsz_p.data() + 8, 1u);
            write_be32(h_stsz_p.data() + 12, static_cast<uint32_t>(hint_samp.size()));
            std::vector<uint8_t> h_stsc_p(20, 0);
            write_be32(h_stsc_p.data() + 4, 1u);
            write_be32(h_stsc_p.data() + 8, 1u);
            write_be32(h_stsc_p.data() + 12, 1u);
            write_be32(h_stsc_p.data() + 16, 1u);
            std::vector<uint8_t> h_stco_p(12, 0);
            write_be32(h_stco_p.data() + 4, 1u);
            write_be32(h_stco_p.data() + 8, static_cast<uint32_t>(mdat_data_off + hint_rel));
            std::vector<uint8_t> h_stbl_p;
            append_vec(h_stbl_p, make_box("stsd", h_stsd_p));
            append_vec(h_stbl_p, make_box("stsz", h_stsz_p));
            append_vec(h_stbl_p, make_box("stsc", h_stsc_p));
            append_vec(h_stbl_p, make_box("stco", h_stco_p));
            std::vector<uint8_t> hdlr_hint(21, 0);
            std::memcpy(hdlr_hint.data() + 4, "hint", 4);
            std::vector<uint8_t> h_mdia_p;
            append_vec(h_mdia_p, make_full("hdlr", 0, hdlr_hint));
            append_vec(h_mdia_p, make_box("minf", make_box("stbl", h_stbl_p)));
            append_vec(moov_p, make_box("trak", make_box("mdia", h_mdia_p)));
        }

        // udta marker box to verify non-track metadata integrity
        append_vec(moov_p, make_box("udta", make_box("name", {'C','H','I','S','E','L'})));

        auto make_meta_iloc = [&]() {
            std::vector<uint8_t> iloc_b(18, 0);
            iloc_b[0] = 0x44;
            put_be16(iloc_b.data() + 2, 1u);
            put_be16(iloc_b.data() + 4, 1u);
            put_be16(iloc_b.data() + 8, 1u);
            write_be32(iloc_b.data() + 10, static_cast<uint32_t>(mdat_data_off + tail_rel));
            write_be32(iloc_b.data() + 14, static_cast<uint32_t>(extra_mdat_tail.size()));
            return make_full("meta", 0, make_full("iloc", 0, iloc_b));
        };
        if (with_moov_iloc) append_vec(moov_p, make_meta_iloc());

        std::vector<uint8_t> file;
        append_vec(file, ftyp);
        append_vec(file, free_top);
        append_vec(file, mdat);
        append_vec(file, make_box("moov", moov_p));
        if (with_top_iloc) append_vec(file, make_meta_iloc());
        return file;
    };

    auto write_vec = [](const fs::path& p, const std::vector<uint8_t>& v) {
        std::ofstream o(p, std::ios::binary | std::ios::trunc);
        o.write(reinterpret_cast<const char*>(v.data()), static_cast<std::streamsize>(v.size()));
    };

    Config silent;
    silent.on_message = [](MessageLevel, std::string_view) {};

    const std::vector<uint8_t> item_tail = {'I','T','E','M','P','A','Y','L','O','A','D','1','2','3','4','5'};

    // 1. top-level meta/iloc refused, and verifier catches offset shift
    const fs::path iloc_top_p = dir / "iloc_top.m4a";
    const fs::path iloc_top_out = dir / "iloc_top_out.m4a";
    write_vec(iloc_top_p, build_m4a(true, false, false, 24, item_tail));
    EXPECT(!pack_file(iloc_top_p, iloc_top_out, silent));
    EXPECT(!fs::exists(iloc_top_out));
    EXPECT(verify_equal(iloc_top_p, iloc_top_p));
    const fs::path iloc_shifted_p = dir / "iloc_shifted.m4a";
    write_vec(iloc_shifted_p, build_m4a(true, false, false, 0, item_tail));
    EXPECT(!verify_equal(iloc_top_p, iloc_shifted_p));

    // 2. moov-level meta/iloc and quicktime zero-terminated udta/meta/iloc refused
    const fs::path iloc_moov_p = dir / "iloc_moov.m4a";
    const fs::path iloc_moov_out = dir / "iloc_moov_out.m4a";
    write_vec(iloc_moov_p, build_m4a(false, true, false, 24, item_tail));
    EXPECT(!pack_file(iloc_moov_p, iloc_moov_out, silent));
    EXPECT(!fs::exists(iloc_moov_out));

    // quicktime udta with trailing 4-byte zero terminator after meta/iloc
    {
        std::vector<uint8_t> qt_base = build_m4a(false, false, false, 24, item_tail);
        // find moov box and replace udta with udta(meta(iloc) + 4 zero bytes)
        std::size_t moov_off = 0;
        while (moov_off + 8 <= qt_base.size()) {
            const uint32_t sz = read_be32(qt_base.data() + moov_off);
            if (std::memcmp(qt_base.data() + moov_off + 4, "moov", 4) == 0) break;
            moov_off += sz;
        }
        EXPECT(moov_off + 8 <= qt_base.size());
        std::vector<uint8_t> iloc_b(18, 0);
        iloc_b[0] = 0x44;
        put_be16(iloc_b.data() + 2, 1u);
        put_be16(iloc_b.data() + 4, 1u);
        put_be16(iloc_b.data() + 8, 1u);
        write_be32(iloc_b.data() + 10, 80u);
        write_be32(iloc_b.data() + 14, static_cast<uint32_t>(item_tail.size()));
        std::vector<uint8_t> udta_p = make_full("meta", 0, make_full("iloc", 0, iloc_b));
        udta_p.insert(udta_p.end(), 4, 0u); // quicktime 32-bit zero terminator
        const auto qt_udta = make_box("udta", udta_p);

        const uint32_t orig_moov_sz = read_be32(qt_base.data() + moov_off);
        std::vector<uint8_t> moov_payload(qt_base.begin() + static_cast<std::ptrdiff_t>(moov_off + 8),
                                          qt_base.begin() + static_cast<std::ptrdiff_t>(moov_off + orig_moov_sz));
        append_vec(moov_payload, qt_udta);
        std::vector<uint8_t> qt_file(qt_base.begin(), qt_base.begin() + static_cast<std::ptrdiff_t>(moov_off));
        append_vec(qt_file, make_box("moov", moov_payload));

        const fs::path qt_p = dir / "qt_udta_iloc.m4a";
        const fs::path qt_out = dir / "qt_udta_iloc_out.m4a";
        write_vec(qt_p, qt_file);
        EXPECT(!pack_file(qt_p, qt_out, silent));
        EXPECT(!fs::exists(qt_out));
    }

    // 3. rtp hint track refused, and verifier rejects shrunk audio next to hint track
    const fs::path hint_p = dir / "hint.mp4";
    const fs::path hint_out = dir / "hint_out.mp4";
    write_vec(hint_p, build_m4a(false, false, true, 24, {}));
    EXPECT(!pack_file(hint_p, hint_out, silent));
    EXPECT(!fs::exists(hint_out));
    EXPECT(verify_equal(hint_p, hint_p));
    const fs::path hint_shrunk_p = dir / "hint_shrunk.mp4";
    write_vec(hint_shrunk_p, build_m4a(false, false, true, 0, {}));
    EXPECT(!verify_equal(hint_p, hint_shrunk_p));

    // 4. strict verifier catches mutations in unreferenced mdat gap bytes and non-track moov boxes
    const fs::path strict_in = dir / "strict_in.m4a";
    const fs::path strict_out = dir / "strict_out.m4a";
    write_vec(strict_in, build_m4a(false, false, false, 24, item_tail));
    EXPECT(pack_file(strict_in, strict_out, silent));
    EXPECT(verify_equal(strict_in, strict_out));

    std::vector<uint8_t> out_bytes;
    {
        std::ifstream f(strict_out, std::ios::binary | std::ios::ate);
        out_bytes.resize(static_cast<std::size_t>(f.tellg()));
        f.seekg(0);
        f.read(reinterpret_cast<char*>(out_bytes.data()), static_cast<std::streamsize>(out_bytes.size()));
    }
    auto find_seq = [](const std::vector<uint8_t>& hay, const char* needle) -> std::size_t {
        const std::size_t n = std::strlen(needle);
        for (std::size_t i = 0; i + n <= hay.size(); ++i) {
            if (std::memcmp(hay.data() + i, needle, n) == 0) return i;
        }
        return hay.size();
    };
    const std::size_t gap_pos = find_seq(out_bytes, "ITEMPAYLOAD");
    EXPECT(gap_pos < out_bytes.size());
    auto mut_gap = out_bytes;
    mut_gap[gap_pos] ^= 0x01u;
    const fs::path mut_gap_p = dir / "mut_gap.m4a";
    write_vec(mut_gap_p, mut_gap);
    EXPECT(!verify_equal(strict_in, mut_gap_p));

    const std::size_t udta_pos = find_seq(out_bytes, "CHISEL");
    EXPECT(udta_pos < out_bytes.size());
    auto mut_udta = out_bytes;
    mut_udta[udta_pos] ^= 0x01u;
    const fs::path mut_udta_p = dir / "mut_udta.m4a";
    write_vec(mut_udta_p, mut_udta);
    EXPECT(!verify_equal(strict_in, mut_udta_p));

    // 5. empty 0-byte chunk at exact boundary between two adjacent mdat boxes
    {
        const auto ftyp = make_box("ftyp", {'i','s','o','m', 0,0,0,0, 'i','s','o','m'});
        const uint32_t m1_data = static_cast<uint32_t>(ftyp.size() + 8u);
        std::vector<uint8_t> stsz_p(12 + 12, 0);
        write_be32(stsz_p.data() + 8, 3u);
        write_be32(stsz_p.data() + 12, 100u);
        write_be32(stsz_p.data() + 16, 0u);
        write_be32(stsz_p.data() + 20, 100u);
        std::vector<uint8_t> stsc_p(20, 0);
        write_be32(stsc_p.data() + 4, 1u);
        write_be32(stsc_p.data() + 8, 1u);
        write_be32(stsc_p.data() + 12, 1u);
        write_be32(stsc_p.data() + 16, 1u);
        std::vector<uint8_t> stco_p(8 + 12, 0);
        write_be32(stco_p.data() + 4, 3u);
        write_be32(stco_p.data() + 8, m1_data);
        write_be32(stco_p.data() + 12, m1_data + 100u); // exact end of mdat1 / start of mdat2
        write_be32(stco_p.data() + 16, m1_data + 108u);
        std::vector<uint8_t> stbl_p;
        append_vec(stbl_p, make_box("stsz", stsz_p));
        append_vec(stbl_p, make_box("stsc", stsc_p));
        append_vec(stbl_p, make_box("stco", stco_p));
        std::vector<uint8_t> moov_p;
        append_vec(moov_p, make_box("trak", make_box("mdia", make_box("minf", make_box("stbl", stbl_p)))));
        append_vec(moov_p, make_box("free", std::vector<uint8_t>(64, 0)));
        std::vector<uint8_t> mp4;
        append_vec(mp4, ftyp);
        append_vec(mp4, make_box("mdat", std::vector<uint8_t>(100, 'x')));
        append_vec(mp4, make_box("mdat", std::vector<uint8_t>(100, 'y')));
        append_vec(mp4, make_box("moov", moov_p));
        const fs::path ec_in = dir / "empty_chunk_in.mp4";
        const fs::path ec_out = dir / "empty_chunk_out.mp4";
        write_vec(ec_in, mp4);
        EXPECT(pack_file(ec_in, ec_out, silent));
        EXPECT(fs::file_size(ec_out) < fs::file_size(ec_in));
        EXPECT(verify_equal(ec_in, ec_out));
    }

#ifndef _WIN32
    // 6. in-place repack preserves symlink and 0600 permissions; new output respects umask
    const fs::path sym_target = dir / "sym_target.aac";
    const fs::path sym_link = dir / "sym_link.aac";
    const auto adts_f = wrap_adts_frame(make_silent_sce_rdb(24), 3, 1);
    write_vec(sym_target, adts_f);
    const fs::perms p600 = fs::perms::owner_read | fs::perms::owner_write;
    fs::permissions(sym_target, p600, fs::perm_options::replace, ec);
    EXPECT(!ec);
    fs::create_symlink(sym_target, sym_link, ec);
    EXPECT(!ec);
    const uint64_t before_sz = fs::file_size(sym_target);
    EXPECT(pack_file(sym_link, sym_link, silent));
    EXPECT(fs::is_symlink(sym_link));
    EXPECT(fs::file_size(sym_target) < before_sz);
    EXPECT((fs::status(sym_target).permissions() & fs::perms::mask) == p600);

    const fs::path new_in = dir / "umask_in.aac";
    const fs::path new_out = dir / "umask_new_out.aac";
    fs::remove(new_out, ec);
    write_vec(new_in, adts_f);
    const mode_t cur_umask = ::umask(022);
    ::umask(cur_umask);
    const fs::perms expected_new = static_cast<fs::perms>(0666u & ~static_cast<unsigned>(cur_umask));
    EXPECT(pack_file(new_in, new_out, silent));
    EXPECT((fs::status(new_out).permissions() & fs::perms::mask) == expected_new);
#endif

    fs::remove_all(dir, ec);
}

void test_parallel_processes_same_folder() {
    const fs::path dir = fs::temp_directory_path() / "aacpacker_parallel_procs";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    constexpr int kFiles = 12;
    std::vector<fs::path> origs;
    std::vector<fs::path> targets;
    for (int i = 0; i < kFiles; ++i) {
        std::vector<uint8_t> dse(16, static_cast<uint8_t>(0x30 + i));
        std::vector<uint8_t> stream;
        for (int f = 0; f < 40; ++f) {
            const auto frame = wrap_adts_frame(make_silent_sce_rdb(24, false, &dse, true), 3, 1);
            stream.insert(stream.end(), frame.begin(), frame.end());
        }
        const fs::path op = dir / ("ref_" + std::to_string(i) + ".aac");
        const fs::path tp = dir / ("work_" + std::to_string(i) + ".aac");
        for (const auto& p : {op, tp}) {
            std::ofstream o(p, std::ios::binary | std::ios::trunc);
            o.write(reinterpret_cast<const char*>(stream.data()), static_cast<std::streamsize>(stream.size()));
        }
        origs.push_back(op);
        targets.push_back(tp);
    }

    Config cfg;
    cfg.max_threads = 1;
    cfg.on_message = [](MessageLevel, std::string_view) {};

#ifndef _WIN32
    constexpr int kProcs = 6;
    std::vector<pid_t> pids;
    for (int p = 0; p < kProcs; ++p) {
        const pid_t pid = ::fork();
        if (pid == 0) {
            bool ok = true;
            for (int i = p; i < kFiles; i += kProcs) {
                if (!pack_file(targets[static_cast<std::size_t>(i)],
                               targets[static_cast<std::size_t>(i)], cfg)) {
                    ok = false;
                }
            }
            ::_exit(ok ? 0 : 1);
        }
        EXPECT(pid > 0);
        pids.push_back(pid);
    }
    for (pid_t pid : pids) {
        int status = 0;
        EXPECT(::waitpid(pid, &status, 0) == pid);
        EXPECT(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
#else
    std::vector<std::thread> threads;
    std::atomic<int> failures{0};
    for (int i = 0; i < kFiles; ++i) {
        threads.emplace_back([&, i]() {
            if (!pack_file(targets[static_cast<std::size_t>(i)],
                           targets[static_cast<std::size_t>(i)], cfg)) {
                failures++;
            }
        });
    }
    for (auto& t : threads) t.join();
    EXPECT(failures.load() == 0);
#endif

    // every file must have shrunk and still match its own unique original (not another file's)
    for (int i = 0; i < kFiles; ++i) {
        const auto idx = static_cast<std::size_t>(i);
        EXPECT(fs::file_size(targets[idx]) < fs::file_size(origs[idx]));
        EXPECT(verify_equal(origs[idx], targets[idx]));
    }
    // no leftover temp files in directory
    int tmp_left = 0;
    for (const auto& entry : fs::directory_iterator(dir, ec)) {
        const std::string name = entry.path().filename().u8string();
        if (name.rfind(".aacp-", 0) == 0) tmp_left++;
    }
    EXPECT(tmp_left == 0);

    fs::remove_all(dir, ec);
}

void test_isobmff_safety_and_c2pa_guards() {
    const fs::path dir = fs::temp_directory_path() / "aacpacker_safety_guards";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    auto write_vec = [](const fs::path& p, const std::vector<uint8_t>& v) {
        std::ofstream o(p, std::ios::binary | std::ios::trunc);
        o.write(reinterpret_cast<const char*>(v.data()), static_cast<std::streamsize>(v.size()));
    };
    auto read_vec = [](const fs::path& p) {
        std::ifstream i(p, std::ios::binary | std::ios::ate);
        std::vector<uint8_t> out(static_cast<std::size_t>(i.tellg()));
        i.seekg(0);
        if (!out.empty()) {
            i.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(out.size()));
        }
        return out;
    };
    auto put_be16 = [](uint8_t* p, uint16_t v) {
        p[0] = static_cast<uint8_t>((v >> 8u) & 0xFFu);
        p[1] = static_cast<uint8_t>(v & 0xFFu);
    };
    auto make_full = [](const char (&tag)[5], uint32_t vf, const std::vector<uint8_t>& body) {
        std::vector<uint8_t> p(4, 0);
        write_be32(p.data(), vf);
        append_vec(p, body);
        return make_box(tag, p);
    };

    struct LayoutOpts {
        std::size_t fil_pad = 24;
        std::vector<uint8_t> pre_mdat_extra;
        std::vector<uint8_t> post_moov_extra;
        std::vector<uint8_t> moov_extra;
        bool add_stray_stco_track = false;
    };

    auto build_case = [&](const LayoutOpts& opt) {
        const auto ftyp = make_box("ftyp", {'M','4','A',' ', 0,0,0,0, 'M','4','A',' ','i','s','o','m'});
        const auto zero_free = make_box("free", std::vector<uint8_t>(16, 0));
        const auto s0 = make_silent_sce_rdb(opt.fil_pad, false);
        const auto s1 = make_silent_sce_rdb(opt.fil_pad, false);
        std::vector<uint8_t> mdat_p;
        append_vec(mdat_p, s0);
        append_vec(mdat_p, s1);
        const auto mdat = make_box("mdat", mdat_p);
        const uint64_t mdat_data_off = ftyp.size() + zero_free.size() + opt.pre_mdat_extra.size() + 8u;

        const std::vector<uint8_t> esds_p = {
            0,0,0,0, 0x03, 0x19, 0x00,0x01, 0x00,
            0x04, 0x11, 0x40, 0x15, 0,0,0, 0,0,0,0, 0,0,0,0,
            0x05, 0x02, 0x11, 0x88, 0x06, 0x01, 0x02
        };
        std::vector<uint8_t> mp4a_p(28, 0);
        put_be16(mp4a_p.data() + 6, 1u);
        put_be16(mp4a_p.data() + 16, 1u);
        put_be16(mp4a_p.data() + 18, 16u);
        write_be32(mp4a_p.data() + 24, 48000u << 16u);
        append_vec(mp4a_p, make_box("esds", esds_p));
        std::vector<uint8_t> stsd_p(8, 0);
        write_be32(stsd_p.data() + 4, 1u);
        append_vec(stsd_p, make_box("mp4a", mp4a_p));

        std::vector<uint8_t> stsz_p(20, 0);
        write_be32(stsz_p.data() + 8, 2u);
        write_be32(stsz_p.data() + 12, static_cast<uint32_t>(s0.size()));
        write_be32(stsz_p.data() + 16, static_cast<uint32_t>(s1.size()));

        std::vector<uint8_t> stsc_p(20, 0);
        write_be32(stsc_p.data() + 4, 1u);
        write_be32(stsc_p.data() + 8, 1u);
        write_be32(stsc_p.data() + 12, 2u);
        write_be32(stsc_p.data() + 16, 1u);

        std::vector<uint8_t> stco_p(12, 0);
        write_be32(stco_p.data() + 4, 1u);
        write_be32(stco_p.data() + 8, static_cast<uint32_t>(mdat_data_off));

        std::vector<uint8_t> stbl_p;
        append_vec(stbl_p, make_box("stsd", stsd_p));
        append_vec(stbl_p, make_box("stsz", stsz_p));
        append_vec(stbl_p, make_box("stsc", stsc_p));
        append_vec(stbl_p, make_box("stco", stco_p));

        std::vector<uint8_t> moov_p;
        append_vec(moov_p, make_box("trak", make_box("mdia", make_box("minf", make_box("stbl", stbl_p)))));
        if (opt.add_stray_stco_track) {
            // damaged stbl (size 8) leaves stco directly under minf
            std::vector<uint8_t> stray_minf;
            append_vec(stray_minf, make_box("stbl", {}));
            append_vec(stray_minf, make_box("stco", stco_p));
            append_vec(moov_p, make_box("trak", make_box("mdia", make_box("minf", stray_minf))));
        }
        append_vec(moov_p, opt.moov_extra);

        std::vector<uint8_t> file;
        append_vec(file, ftyp);
        append_vec(file, zero_free);
        append_vec(file, opt.pre_mdat_extra);
        append_vec(file, mdat);
        append_vec(file, make_box("moov", moov_p));
        append_vec(file, opt.post_moov_extra);
        return file;
    };

    Config silent;
    silent.on_message = [](MessageLevel, std::string_view) {};

    // 1. non-zero free/skip boxes preserved; zero-only free boxes stripped; verifier catches loss
    {
        const std::vector<uint8_t> cam_free_payload = {'$','G','P','R','M','C',',','1','2','0','0','0','0'};
        const std::vector<uint8_t> cam_skip_payload = {'C','N','C','V','C','a','n','o','n'};
        const std::vector<uint8_t> moov_free_payload = {'N','O','N','Z','E','R','O','M','O','O','V'};
        std::vector<uint8_t> pre;
        append_vec(pre, make_box("free", cam_free_payload));
        append_vec(pre, make_box("skip", cam_skip_payload));
        std::vector<uint8_t> udta_p;
        append_vec(udta_p, make_box("free", std::vector<uint8_t>(32, 0)));
        append_vec(udta_p, make_box("free", moov_free_payload));

        LayoutOpts opt;
        opt.pre_mdat_extra = pre;
        opt.moov_extra = make_box("udta", udta_p);

        const fs::path in_p = dir / "nonzero_pad_in.mp4";
        const fs::path out_p = dir / "nonzero_pad_out.mp4";
        write_vec(in_p, build_case(opt));

        Stats st;
        EXPECT(pack_file(in_p, out_p, silent, &st));
        // only the two zero-only free boxes (24 B top + 40 B nested) may be stripped
        EXPECT(st.mp4_padding_saved_bytes == 64u);
        EXPECT(st.frames_shrunk == 2u);
        EXPECT(verify_equal(in_p, out_p));

        const auto out_bytes = read_vec(out_p);
        auto contains = [&](const std::vector<uint8_t>& sub) {
            for (std::size_t i = 0; i + sub.size() <= out_bytes.size(); ++i) {
                if (std::memcmp(out_bytes.data() + i, sub.data(), sub.size()) == 0) return true;
            }
            return false;
        };
        EXPECT(contains(cam_free_payload));
        EXPECT(contains(cam_skip_payload));
        EXPECT(contains(moov_free_payload));

        // verifier must reject an output that dropped non-zero free/skip boxes
        LayoutOpts dropped_opt = opt;
        dropped_opt.fil_pad = 0;
        dropped_opt.pre_mdat_extra.clear();
        const fs::path dropped_p = dir / "nonzero_pad_dropped.mp4";
        write_vec(dropped_p, build_case(dropped_opt));
        EXPECT(!verify_equal(in_p, dropped_p));
    }

    // 2. stray stco outside stbl refused, and verifier rejects modified file
    {
        LayoutOpts opt;
        opt.add_stray_stco_track = true;
        const fs::path in_p = dir / "stray_stco.mov";
        const fs::path out_p = dir / "stray_stco_out.mov";
        const fs::path bad_p = dir / "stray_stco_bad.mov";
        write_vec(in_p, build_case(opt));
        EXPECT(!pack_file(in_p, out_p, silent));
        EXPECT(!fs::exists(out_p));
        EXPECT(verify_equal(in_p, in_p));
        opt.fil_pad = 0;
        write_vec(bad_p, build_case(opt));
        EXPECT(!verify_equal(in_p, bad_p));
    }

    // 3. novatek gps index inside moov refused, and verifier rejects modified file
    {
        LayoutOpts opt;
        opt.moov_extra = make_box("gps ", std::vector<uint8_t>(16, 0x01));
        const fs::path in_p = dir / "novatek_gps.mp4";
        const fs::path out_p = dir / "novatek_gps_out.mp4";
        const fs::path bad_p = dir / "novatek_gps_bad.mp4";
        write_vec(in_p, build_case(opt));
        EXPECT(!pack_file(in_p, out_p, silent));
        EXPECT(!fs::exists(out_p));
        EXPECT(verify_equal(in_p, in_p));
        opt.fil_pad = 0;
        write_vec(bad_p, build_case(opt));
        EXPECT(!verify_equal(in_p, bad_p));
    }

    // 4. iloc nested inside meco/meta refused, and verifier rejects modified file
    {
        LayoutOpts opt;
        opt.post_moov_extra = make_box("meco", make_full("meta", 0, make_full("iloc", 0, std::vector<uint8_t>(18, 0))));
        const fs::path in_p = dir / "meco_iloc.m4a";
        const fs::path out_p = dir / "meco_iloc_out.m4a";
        const fs::path bad_p = dir / "meco_iloc_bad.m4a";
        write_vec(in_p, build_case(opt));
        EXPECT(!pack_file(in_p, out_p, silent));
        EXPECT(!fs::exists(out_p));
        EXPECT(verify_equal(in_p, in_p));
        opt.fil_pad = 0;
        write_vec(bad_p, build_case(opt));
        EXPECT(!verify_equal(in_p, bad_p));
    }

    // 5. c2pa uuid manifest in isobmff refused, and verifier rejects modified file
    {
        const std::vector<uint8_t> c2pa_payload = {
            0xD8u, 0xFEu, 0xC3u, 0xD6u, 0x1Bu, 0x0Eu, 0x48u, 0x3Cu,
            0x92u, 0x97u, 0x58u, 0x28u, 0x87u, 0x7Eu, 0xC4u, 0x81u,
            'j', 'u', 'm', 'b', 0, 0, 0, 0
        };
        LayoutOpts opt;
        opt.pre_mdat_extra = make_box("uuid", c2pa_payload);
        const fs::path in_p = dir / "c2pa.mp4";
        const fs::path out_p = dir / "c2pa_out.mp4";
        const fs::path bad_p = dir / "c2pa_bad.mp4";
        write_vec(in_p, build_case(opt));
        EXPECT(!pack_file(in_p, out_p, silent));
        EXPECT(!fs::exists(out_p));
        EXPECT(verify_equal(in_p, in_p));
        opt.fil_pad = 0;
        write_vec(bad_p, build_case(opt));
        EXPECT(!verify_equal(in_p, bad_p));
    }

    // 6. c2pa manifest inside adts id3v2 refused, and verifier rejects modified file
    {
        auto build_c2pa_adts = [&](const char* mime, std::size_t fil_pad) {
            const std::size_t mlen = std::strlen(mime);
            const std::size_t tag_len = mlen + 16u;
            std::vector<uint8_t> v(10u + tag_len, 0);
            v[0] = 'I'; v[1] = 'D'; v[2] = '3'; v[3] = 3;
            v[6] = static_cast<uint8_t>((tag_len >> 21u) & 0x7Fu);
            v[7] = static_cast<uint8_t>((tag_len >> 14u) & 0x7Fu);
            v[8] = static_cast<uint8_t>((tag_len >> 7u) & 0x7Fu);
            v[9] = static_cast<uint8_t>(tag_len & 0x7Fu);
            std::memcpy(v.data() + 10u, "GEOB", 4);
            std::memcpy(v.data() + 20u, mime, mlen);
            append_vec(v, wrap_adts_frame(make_silent_sce_rdb(fil_pad), 3, 1));
            return v;
        };
        for (const char* mime : {"application/c2pa", "application/x-c2pa-manifest-store"}) {
            const fs::path in_p = dir / "c2pa.aac";
            const fs::path out_p = dir / "c2pa_out.aac";
            const fs::path bad_p = dir / "c2pa_bad.aac";
            write_vec(in_p, build_c2pa_adts(mime, 24));
            write_vec(bad_p, build_c2pa_adts(mime, 0));
            EXPECT(!pack_file(in_p, out_p, silent));
            EXPECT(!fs::exists(out_p));
            EXPECT(verify_equal(in_p, in_p));
            EXPECT(!verify_equal(in_p, bad_p));
        }
    }

    fs::remove_all(dir, ec);
}

void test_fil_encoder_signature_preservation() {
    auto make_sce_with_fils = [](const std::vector<std::vector<uint8_t>>& fils) {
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
        for (const auto& payload : fils) {
            bw.write(6, 3); // id_fil
            const std::size_t n = payload.size();
            if (n >= 15u) {
                bw.write(15, 4);
                bw.write(static_cast<uint32_t>(n - 14u), 8);
            } else {
                bw.write(static_cast<uint32_t>(n), 4);
            }
            for (uint8_t b : payload) bw.write(b, 8);
        }
        bw.write(7, 3); // id_end
        bw.align_byte();
        return bw.buf;
    };

    // ext_type 0 (0x00) carrying encoder string "libfaac 1.28" plus standard padding fil elements
    const std::vector<uint8_t> faac_sig = {
        0x00u, 0x00u, 'l','i','b','f','a','a','c',' ','1','.','2','8', 0x00u
    };
    const std::vector<uint8_t> pad_ext1 = {0x10u, 0xA5u, 0xA5u, 0xA5u, 0xA5u, 0x00u, 0xA5u};
    const std::vector<uint8_t> pad_ext0(8, 0x00u);
    const std::vector<uint8_t> text_ext1 = {0x10u, 'L','a','v','c'};
    const std::vector<uint8_t> nonzero_nibble = {0x05u, 0x00u, 0x00u};

    const auto orig_rdb = make_sce_with_fils({faac_sig, pad_ext1, pad_ext0});
    const auto expected_rdb = make_sce_with_fils({faac_sig});
    const auto stripped_rdb = make_sce_with_fils({});

    const FrameResult fr = pack_frame(orig_rdb.data(), orig_rdb.size(), 3, Config{});
    EXPECT(fr.parsed);
    EXPECT(fr.shrunk);
    EXPECT(fr.verified);
    EXPECT(fr.data == expected_rdb);
    EXPECT(verify_frame_equal(orig_rdb.data(), orig_rdb.size(), fr.data.data(), fr.data.size(), 3));
    EXPECT(!verify_frame_equal(orig_rdb.data(), orig_rdb.size(), stripped_rdb.data(), stripped_rdb.size(), 3));

    // non-filler ext_type 1 payload and non-zero low nibble on ext_type 0 must also stay
    const auto misc_orig = make_sce_with_fils({text_ext1, nonzero_nibble, pad_ext1});
    const auto misc_expected = make_sce_with_fils({text_ext1, nonzero_nibble});
    const FrameResult fr_misc = pack_frame(misc_orig.data(), misc_orig.size(), 3, Config{});
    EXPECT(fr_misc.parsed);
    EXPECT(fr_misc.shrunk);
    EXPECT(fr_misc.data == misc_expected);
    EXPECT(!verify_frame_equal(misc_orig.data(), misc_orig.size(), stripped_rdb.data(), stripped_rdb.size(), 3));

    // end-to-end adts file check with verify_equal
    const fs::path dir = fs::temp_directory_path() / "aacpacker_fil_sig";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    const fs::path in_p = dir / "sig_in.aac";
    const fs::path out_p = dir / "sig_out.aac";
    const fs::path bad_p = dir / "sig_bad.aac";
    auto write_adts = [](const fs::path& p, const std::vector<uint8_t>& rdb) {
        const auto frame = wrap_adts_frame(rdb, 3, 1);
        std::ofstream o(p, std::ios::binary | std::ios::trunc);
        o.write(reinterpret_cast<const char*>(frame.data()), static_cast<std::streamsize>(frame.size()));
    };
    write_adts(in_p, orig_rdb);
    write_adts(bad_p, stripped_rdb);

    EXPECT(pack_file(in_p, out_p, Config{}));
    EXPECT(fs::file_size(out_p) < fs::file_size(in_p));
    EXPECT(verify_equal(in_p, out_p));
    EXPECT(!verify_equal(in_p, bad_p));

    fs::remove_all(dir, ec);
}

void test_parallel_verify_equal() {
    const fs::path dir = fs::temp_directory_path() / "aacpacker_parallel_verify";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    auto write_vec = [](const fs::path& p, const std::vector<uint8_t>& v) {
        std::ofstream o(p, std::ios::binary | std::ios::trunc);
        o.write(reinterpret_cast<const char*>(v.data()), static_cast<std::streamsize>(v.size()));
    };

    const auto good_rdb = make_pns_sce_rdb(120, 135, 256);
    const auto bad_rdb = make_pns_sce_rdb(120, 136, 256);
    const auto good_packed_fr = pack_frame(good_rdb.data(), good_rdb.size(), 3, Config{});
    EXPECT(good_packed_fr.parsed && good_packed_fr.verified);

    const std::thread::id owner = std::this_thread::get_id();
    std::atomic<int> pf_calls{0};
    std::atomic<int> bad_msg_thread{0};
    Config vcfg;
    vcfg.parallel_for = [&](std::size_t n, const std::function<void(std::size_t)>& body) {
        pf_calls.fetch_add(1, std::memory_order_relaxed);
        const std::size_t n_threads = std::min<std::size_t>(4u, n);
        std::atomic<std::size_t> next{0};
        std::vector<std::thread> workers;
        workers.reserve(n_threads);
        for (std::size_t t = 0; t < n_threads; ++t) {
            workers.emplace_back([&]() {
                while (true) {
                    const std::size_t idx = next.fetch_add(1u, std::memory_order_relaxed);
                    if (idx >= n) break;
                    body(idx);
                }
            });
        }
        for (auto& w : workers) w.join();
    };
    vcfg.on_message = [&](MessageLevel, std::string_view) {
        if (std::this_thread::get_id() != owner) bad_msg_thread.fetch_add(1, std::memory_order_relaxed);
    };

    // 1. adts: verify good multi-window stream and reject single mutated frame at start/middle/end
    {
        constexpr std::size_t kFrames = 8400; // crosses the 8192-frame streaming window boundary
        const auto good_frame = wrap_adts_frame(good_rdb, 3, 1);
        const auto bad_frame = wrap_adts_frame(bad_rdb, 3, 1);
        const auto packed_frame = wrap_adts_frame(good_packed_fr.data, 3, 1);

        auto build_adts = [&](const std::vector<uint8_t>& base_frame, std::size_t mutate_idx) {
            std::vector<uint8_t> out;
            out.reserve(kFrames * base_frame.size());
            for (std::size_t i = 0; i < kFrames; ++i) {
                append_vec(out, (i == mutate_idx) ? bad_frame : base_frame);
            }
            return out;
        };

        const fs::path orig_p = dir / "par_orig.aac";
        const fs::path packed_p = dir / "par_packed.aac";
        write_vec(orig_p, build_adts(good_frame, kFrames));
        EXPECT(pack_file(orig_p, packed_p, vcfg));

        pf_calls.store(0);
        EXPECT(verify_equal(orig_p, packed_p, vcfg));
        EXPECT(pf_calls.load() >= 2);
        EXPECT(bad_msg_thread.load() == 0);
        // legacy overloads must remain unambiguous and pass
        EXPECT(verify_equal(orig_p, packed_p));
        EXPECT(verify_equal(orig_p, packed_p, MessageSink([](MessageLevel, std::string_view) {})));

        for (std::size_t pos : {std::size_t{0}, kFrames / 2u, kFrames - 1u}) {
            const fs::path mut_p = dir / ("par_mut_" + std::to_string(pos) + ".aac");
            write_vec(mut_p, build_adts(packed_frame, pos));
            pf_calls.store(0);
            EXPECT(!verify_equal(orig_p, mut_p, vcfg));
            EXPECT(pf_calls.load() >= 1);
        }
    }

    // 2. isobmff: multi-chunk m4a verified with external parallel_for, rejecting start/middle/end mutations
    {
        constexpr std::size_t kChunks = 12;
        constexpr std::size_t kPerChunk = 60;
        constexpr std::size_t kSamples = kChunks * kPerChunk;
        auto put_be16 = [](uint8_t* p, uint16_t v) {
            p[0] = static_cast<uint8_t>((v >> 8u) & 0xFFu);
            p[1] = static_cast<uint8_t>(v & 0xFFu);
        };

        auto build_m4a_n = [&](const std::vector<uint8_t>& base_rdb, std::size_t mutate_idx) {
            const auto ftyp = make_box("ftyp", {'M','4','A',' ', 0,0,0,0, 'M','4','A',' ','i','s','o','m'});
            const uint64_t mdat_data_off = ftyp.size() + 8u;
            std::vector<uint8_t> mdat_p;
            std::vector<uint32_t> sizes(kSamples, 0);
            std::vector<uint32_t> offsets(kChunks, 0);
            for (std::size_t c = 0; c < kChunks; ++c) {
                offsets[c] = static_cast<uint32_t>(mdat_data_off + mdat_p.size());
                for (std::size_t k = 0; k < kPerChunk; ++k) {
                    const std::size_t idx = c * kPerChunk + k;
                    const auto& rdb = (idx == mutate_idx) ? bad_rdb : base_rdb;
                    sizes[idx] = static_cast<uint32_t>(rdb.size());
                    append_vec(mdat_p, rdb);
                }
            }
            const auto mdat = make_box("mdat", mdat_p);

            const std::vector<uint8_t> esds_p = {
                0,0,0,0, 0x03, 0x19, 0x00,0x01, 0x00,
                0x04, 0x11, 0x40, 0x15, 0,0,0, 0,0,0,0, 0,0,0,0,
                0x05, 0x02, 0x11, 0x88, 0x06, 0x01, 0x02
            };
            std::vector<uint8_t> mp4a_p(28, 0);
            put_be16(mp4a_p.data() + 6, 1u);
            put_be16(mp4a_p.data() + 16, 1u);
            put_be16(mp4a_p.data() + 18, 16u);
            write_be32(mp4a_p.data() + 24, 48000u << 16u);
            append_vec(mp4a_p, make_box("esds", esds_p));
            std::vector<uint8_t> stsd_p(8, 0);
            write_be32(stsd_p.data() + 4, 1u);
            append_vec(stsd_p, make_box("mp4a", mp4a_p));

            std::vector<uint8_t> stsz_p(12u + 4u * kSamples, 0);
            write_be32(stsz_p.data() + 8, static_cast<uint32_t>(kSamples));
            for (std::size_t i = 0; i < kSamples; ++i) {
                write_be32(stsz_p.data() + 12u + i * 4u, sizes[i]);
            }

            std::vector<uint8_t> stsc_p(20, 0);
            write_be32(stsc_p.data() + 4, 1u);
            write_be32(stsc_p.data() + 8, 1u);
            write_be32(stsc_p.data() + 12, static_cast<uint32_t>(kPerChunk));
            write_be32(stsc_p.data() + 16, 1u);

            std::vector<uint8_t> stco_p(8u + 4u * kChunks, 0);
            write_be32(stco_p.data() + 4, static_cast<uint32_t>(kChunks));
            for (std::size_t c = 0; c < kChunks; ++c) {
                write_be32(stco_p.data() + 8u + c * 4u, offsets[c]);
            }

            std::vector<uint8_t> stbl_p;
            append_vec(stbl_p, make_box("stsd", stsd_p));
            append_vec(stbl_p, make_box("stsz", stsz_p));
            append_vec(stbl_p, make_box("stsc", stsc_p));
            append_vec(stbl_p, make_box("stco", stco_p));
            const auto moov = make_box("moov", make_box("trak", make_box("mdia", make_box("minf", make_box("stbl", stbl_p)))));

            std::vector<uint8_t> file;
            append_vec(file, ftyp);
            append_vec(file, mdat);
            append_vec(file, moov);
            return file;
        };

        const fs::path orig_p = dir / "par_orig.m4a";
        const fs::path packed_p = dir / "par_packed.m4a";
        write_vec(orig_p, build_m4a_n(good_rdb, kSamples));
        EXPECT(pack_file(orig_p, packed_p, vcfg));

        pf_calls.store(0);
        EXPECT(verify_equal(orig_p, packed_p, vcfg));
        EXPECT(pf_calls.load() >= 1);
        EXPECT(bad_msg_thread.load() == 0);
        EXPECT(verify_equal(orig_p, packed_p));

        for (std::size_t pos : {std::size_t{0}, kSamples / 2u, kSamples - 1u}) {
            const fs::path mut_p = dir / ("par_mut_" + std::to_string(pos) + ".m4a");
            write_vec(mut_p, build_m4a_n(good_packed_fr.data, pos));
            pf_calls.store(0);
            EXPECT(!verify_equal(orig_p, mut_p, vcfg));
            EXPECT(pf_calls.load() >= 1);
        }
    }

    fs::remove_all(dir, ec);
}

} // namespace

int main() {
    test_bitstream_and_tables();
    test_frame_pack_and_sbr_preservation();
    test_dse_and_pns_global_gain();
    test_adts_crc16_recompute_and_strip();
    test_adts_multi_rdb_passthrough();
    test_isobmff_co64_largesize_and_inplace();
    test_adts_id3_parallel_for_and_on_message();
    test_corrupt_mp4_boxes_fail_cleanly();
    test_pulse_data_and_verifier();
    test_is_ms_mask_present_and_verifier();
    test_isobmff_iloc_hint_verifier_and_inplace_metadata();
    test_parallel_processes_same_folder();
    test_isobmff_safety_and_c2pa_guards();
    test_fil_encoder_signature_preservation();
    test_parallel_verify_equal();
    if (g_failures == 0) {
        std::printf("All aacpacker unit tests passed.\n");
        return EXIT_SUCCESS;
    }
    std::fprintf(stderr, "%d test(s) failed.\n", g_failures);
    return EXIT_FAILURE;
}
