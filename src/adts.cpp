#include "adts.hpp"
#include "aac_frame.hpp"
#include "bitstream.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <vector>

namespace aacpacker::detail {

namespace {

struct AdtsFrameRef {
    std::size_t offset = 0;
    std::size_t frame_len = 0;
    std::size_t hdr_len = 0;
    bool protection_absent = true;
    int profile = 0;
    int sf_idx = 0;
    int chan_cfg = 0;
    int num_rdb = 0;
};

struct AdtsLayout {
    std::size_t head_tag_end = 0;
    std::size_t tail_tag_start = 0;
    std::vector<AdtsFrameRef> frames;
};

std::size_t skip_id3v2(const uint8_t* data, std::size_t size) {
    std::size_t pos = 0;
    while (pos + 10 <= size && data[pos] == 'I' && data[pos + 1] == 'D' && data[pos + 2] == '3') {
        if (data[pos + 3] == 0xFF || data[pos + 4] == 0xFF) break;
        if (((static_cast<unsigned>(data[pos + 6]) | static_cast<unsigned>(data[pos + 7]) |
              static_cast<unsigned>(data[pos + 8]) | static_cast<unsigned>(data[pos + 9])) & 0x80u) != 0u) break;
        const std::size_t tag_len =
            (static_cast<std::size_t>(data[pos + 6]) << 21u) |
            (static_cast<std::size_t>(data[pos + 7]) << 14u) |
            (static_cast<std::size_t>(data[pos + 8]) << 7u) |
            static_cast<std::size_t>(data[pos + 9]);
        const std::size_t footer = (data[pos + 5] & 0x10u) ? 10u : 0u;
        const std::size_t total = 10u + tag_len + footer;
        if (total > size - pos) return size + 1; // truncated id3v2
        pos += total;
    }
    return pos;
}

bool id3v2_has_c2pa(const uint8_t* data, std::size_t head_tag_end) {
    if (head_tag_end < 16u) return false;
    static constexpr const char* kNeedles[] = {
        "application/c2pa",
        "application/x-c2pa-manifest-store"
    };
    for (const char* needle : kNeedles) {
        const std::size_t nlen = std::strlen(needle);
        if (nlen > head_tag_end) continue;
        for (std::size_t i = 0; i + nlen <= head_tag_end; ++i) {
            if (data[i] == static_cast<uint8_t>('a') && std::memcmp(data + i, needle, nlen) == 0) {
                return true;
            }
        }
    }
    return false;
}

std::size_t find_tail_tags(const uint8_t* data, std::size_t audio_start, std::size_t size) {
    std::size_t end = size;
    // id3v1 (128 bytes starting with "TAG")
    if (end >= audio_start + 128 && std::memcmp(data + end - 128, "TAG", 3) == 0) {
        end -= 128;
    }
    // apev2 footer (32 bytes starting with "APETAGEX")
    if (end >= audio_start + 32 && std::memcmp(data + end - 32, "APETAGEX", 8) == 0) {
        const uint8_t* f = data + end - 32;
        const uint32_t ver = static_cast<uint32_t>(f[8]) | (static_cast<uint32_t>(f[9]) << 8u) |
                             (static_cast<uint32_t>(f[10]) << 16u) | (static_cast<uint32_t>(f[11]) << 24u);
        const uint32_t ape_sz = static_cast<uint32_t>(f[12]) | (static_cast<uint32_t>(f[13]) << 8u) |
                                (static_cast<uint32_t>(f[14]) << 16u) | (static_cast<uint32_t>(f[15]) << 24u);
        const uint32_t flags = static_cast<uint32_t>(f[20]) | (static_cast<uint32_t>(f[21]) << 8u) |
                               (static_cast<uint32_t>(f[22]) << 16u) | (static_cast<uint32_t>(f[23]) << 24u);
        if (ver == 2000u && ape_sz >= 32u) {
            const std::size_t header_extra = (flags & (1u << 31u)) ? 32u : 0u;
            const std::size_t total = static_cast<std::size_t>(ape_sz) + header_extra;
            if (total <= end - audio_start) end -= total;
        }
    }
    return end;
}

bool parse_adts_header(const uint8_t* p, std::size_t avail, AdtsFrameRef& ref, std::size_t offset) {
    if (avail < 7) return false;
    if (p[0] != 0xFFu || (p[1] & 0xF6u) != 0xF0u) return false;
    const bool protection_absent = (p[1] & 1u) != 0;
    const int profile = static_cast<int>((static_cast<unsigned>(p[2]) >> 6u) & 3u);
    const int sf_idx = static_cast<int>((static_cast<unsigned>(p[2]) >> 2u) & 0xFu);
    const int chan_cfg = static_cast<int>(((static_cast<unsigned>(p[2]) & 1u) << 2u) |
                                          ((static_cast<unsigned>(p[3]) >> 6u) & 3u));
    const std::size_t frame_len =
        (static_cast<std::size_t>(p[3] & 3u) << 11u) |
        (static_cast<std::size_t>(p[4]) << 3u) |
        static_cast<std::size_t>(p[5] >> 5u);
    const int num_rdb = static_cast<int>(p[6] & 3u);
    const std::size_t hdr_len = protection_absent ? 7u : 9u;
    if (sf_idx > 12 || frame_len < hdr_len || frame_len > avail) return false;

    ref.offset = offset;
    ref.frame_len = frame_len;
    ref.hdr_len = hdr_len;
    ref.protection_absent = protection_absent;
    ref.profile = profile;
    ref.sf_idx = sf_idx;
    ref.chan_cfg = chan_cfg;
    ref.num_rdb = num_rdb;
    return true;
}

bool scan_adts_buffer(const uint8_t* data, std::size_t size, AdtsLayout& layout, std::string& err) {
    const std::size_t start = skip_id3v2(data, size);
    if (start > size) {
        err = "truncated ID3v2 tag";
        return false;
    }
    const std::size_t end = find_tail_tags(data, start, size);
    layout.head_tag_end = start;
    layout.tail_tag_start = end;
    layout.frames.clear();

    std::size_t pos = start;
    while (pos < end) {
        AdtsFrameRef ref;
        if (!parse_adts_header(data + pos, end - pos, ref, pos)) {
            err = "invalid or truncated ADTS frame at byte " + std::to_string(pos);
            return false;
        }
        layout.frames.push_back(ref);
        pos += ref.frame_len;
    }
    if (layout.frames.empty()) {
        err = "no ADTS frames found";
        return false;
    }
    return true;
}

bool read_all_bytes(const std::filesystem::path& path, std::vector<uint8_t>& buf) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) return false;
    const std::streampos end_pos = in.tellg();
    if (end_pos < 0) return false;
    buf.resize(static_cast<std::size_t>(end_pos));
    in.seekg(0);
    if (!buf.empty()) {
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
    }
    return in.good() || in.eof();
}

void build_adts_header(uint8_t* dst, const uint8_t* orig_hdr, std::size_t new_frame_len,
                       bool strip_crc) {
    std::memcpy(dst, orig_hdr, 7);
    if (strip_crc) dst[1] |= 1u;
    dst[3] = static_cast<uint8_t>((dst[3] & 0xFCu) | ((new_frame_len >> 11u) & 0x03u));
    dst[4] = static_cast<uint8_t>((new_frame_len >> 3u) & 0xFFu);
    dst[5] = static_cast<uint8_t>(((new_frame_len & 0x07u) << 5u) | 0x1Fu);
    dst[6] = static_cast<uint8_t>((dst[6] & 0x03u) | 0xFCu);
}

bool atomic_write_bytes(const std::filesystem::path& target,
                        const std::vector<uint8_t>& head,
                        const std::vector<std::vector<uint8_t>>& frames,
                        const uint8_t* tail, std::size_t tail_len,
                        std::string& err) {
    TempFile tf;
    if (!tf.create(target, err)) return false;
    if (!head.empty() && !tf.write(head.data(), head.size())) {
        err = "write failed";
        return false;
    }
    for (const auto& f : frames) {
        if (!f.empty() && !tf.write(f.data(), f.size())) {
            err = "write failed";
            return false;
        }
    }
    if (tail_len > 0 && !tf.write(tail, tail_len)) {
        err = "write failed";
        return false;
    }
    return tf.commit(err);
}

bool skip_id3v2_stream(std::ifstream& in, uint64_t file_size, uint64_t& head_end) {
    uint64_t pos = 0;
    std::array<uint8_t, 10> hdr{};
    while (pos + 10u <= file_size) {
        in.clear();
        in.seekg(static_cast<std::streamoff>(pos));
        in.read(reinterpret_cast<char*>(hdr.data()), 10);
        if (!in) return false;
        if (hdr[0] != 'I' || hdr[1] != 'D' || hdr[2] != '3') break;
        if (hdr[3] == 0xFFu || hdr[4] == 0xFFu) break;
        if (((static_cast<unsigned>(hdr[6]) | static_cast<unsigned>(hdr[7]) |
              static_cast<unsigned>(hdr[8]) | static_cast<unsigned>(hdr[9])) & 0x80u) != 0u) break;
        const uint64_t tag_len =
            (static_cast<uint64_t>(hdr[6]) << 21u) |
            (static_cast<uint64_t>(hdr[7]) << 14u) |
            (static_cast<uint64_t>(hdr[8]) << 7u) |
            static_cast<uint64_t>(hdr[9]);
        const uint64_t footer = (hdr[5] & 0x10u) ? 10u : 0u;
        const uint64_t total = 10u + tag_len + footer;
        if (total > file_size - pos) return false;
        pos += total;
    }
    head_end = pos;
    return true;
}

bool id3v2_has_c2pa_stream(std::ifstream& in, uint64_t head_end, bool& has_c2pa) {
    has_c2pa = false;
    if (head_end < 16u) return true;
    constexpr std::size_t kChunk = 65536;
    constexpr std::size_t kOverlap = 40;
    std::vector<uint8_t> buf;
    uint64_t pos = 0;
    while (pos < head_end) {
        const std::size_t n = static_cast<std::size_t>(std::min<uint64_t>(head_end - pos, kChunk));
        buf.resize(n);
        in.clear();
        in.seekg(static_cast<std::streamoff>(pos));
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(n));
        if (!in) return false;
        if (id3v2_has_c2pa(buf.data(), n)) {
            has_c2pa = true;
            return true;
        }
        if (pos + n >= head_end) break;
        pos += n - kOverlap;
    }
    return true;
}

bool find_tail_tags_stream(std::ifstream& in, uint64_t audio_start, uint64_t file_size, uint64_t& tail_start) {
    uint64_t end = file_size;
    if (end >= audio_start + 128u) {
        char tag[3]{};
        in.clear();
        in.seekg(static_cast<std::streamoff>(end - 128u));
        in.read(tag, 3);
        if (!in) return false;
        if (std::memcmp(tag, "TAG", 3) == 0) end -= 128u;
    }
    if (end >= audio_start + 32u) {
        std::array<uint8_t, 32> f{};
        in.clear();
        in.seekg(static_cast<std::streamoff>(end - 32u));
        in.read(reinterpret_cast<char*>(f.data()), 32);
        if (!in) return false;
        if (std::memcmp(f.data(), "APETAGEX", 8) == 0) {
            const uint32_t ver = static_cast<uint32_t>(f[8]) | (static_cast<uint32_t>(f[9]) << 8u) |
                                 (static_cast<uint32_t>(f[10]) << 16u) | (static_cast<uint32_t>(f[11]) << 24u);
            const uint32_t ape_sz = static_cast<uint32_t>(f[12]) | (static_cast<uint32_t>(f[13]) << 8u) |
                                    (static_cast<uint32_t>(f[14]) << 16u) | (static_cast<uint32_t>(f[15]) << 24u);
            const uint32_t flags = static_cast<uint32_t>(f[20]) | (static_cast<uint32_t>(f[21]) << 8u) |
                                   (static_cast<uint32_t>(f[22]) << 16u) | (static_cast<uint32_t>(f[23]) << 24u);
            if (ver == 2000u && ape_sz >= 32u) {
                const uint64_t header_extra = (flags & (1u << 31u)) ? 32u : 0u;
                const uint64_t total = static_cast<uint64_t>(ape_sz) + header_extra;
                if (total <= end - audio_start) end -= total;
            }
        }
    }
    tail_start = end;
    return true;
}

bool stream_compare_range_adts(std::ifstream& fa, uint64_t off_a,
                               std::ifstream& fb, uint64_t off_b, uint64_t len) {
    if (len == 0u) return true;
    std::array<char, 65536> ba{};
    std::array<char, 65536> bb{};
    fa.clear();
    fb.clear();
    fa.seekg(static_cast<std::streamoff>(off_a));
    fb.seekg(static_cast<std::streamoff>(off_b));
    uint64_t left = len;
    while (left > 0u) {
        const std::size_t n = static_cast<std::size_t>(std::min<uint64_t>(left, ba.size()));
        fa.read(ba.data(), static_cast<std::streamsize>(n));
        fb.read(bb.data(), static_cast<std::streamsize>(n));
        if (!fa || !fb) return false;
        if (std::memcmp(ba.data(), bb.data(), n) != 0) return false;
        left -= n;
    }
    return true;
}

// sequential buffered reader over [start, end) to stream adts verification in bounded memory
struct SeqAdtsReader {
    static constexpr std::size_t kBufBytes = 256u * 1024u;
    std::ifstream& in;
    uint64_t remaining = 0;
    std::vector<uint8_t> buf;
    std::size_t pos = 0;
    std::size_t end = 0;

    SeqAdtsReader(std::ifstream& s, uint64_t start, uint64_t stop)
        : in(s), remaining(stop > start ? stop - start : 0u), buf(kBufBytes) {
        in.clear();
        in.seekg(static_cast<std::streamoff>(start));
    }

    [[nodiscard]] bool eof() const { return pos == end && remaining == 0u; }

    bool ensure(std::size_t need) {
        const std::size_t avail = end - pos;
        if (avail >= need) return true;
        if (static_cast<uint64_t>(avail) + remaining < need) return false;
        if (avail > 0u && pos > 0u) std::memmove(buf.data(), buf.data() + pos, avail);
        pos = 0;
        end = avail;
        if (buf.size() < need) buf.resize(need);
        const std::size_t want = static_cast<std::size_t>(std::min<uint64_t>(buf.size() - end, remaining));
        in.read(reinterpret_cast<char*>(buf.data() + end), static_cast<std::streamsize>(want));
        if (!in) return false;
        end += want;
        remaining -= want;
        return (end - pos) >= need;
    }

    bool next_frame(AdtsFrameRef& ref, std::vector<uint8_t>& slab, std::size_t& slab_off) {
        if (!ensure(7u)) return false;
        const std::size_t avail_total = static_cast<std::size_t>(
            std::min<uint64_t>(8192u, static_cast<uint64_t>(end - pos) + remaining));
        if (!parse_adts_header(buf.data() + pos, avail_total, ref, 0u)) return false;
        if (!ensure(ref.frame_len)) return false;
        slab_off = slab.size();
        slab.insert(slab.end(),
                    buf.begin() + static_cast<std::ptrdiff_t>(pos),
                    buf.begin() + static_cast<std::ptrdiff_t>(pos + ref.frame_len));
        pos += ref.frame_len;
        return true;
    }
};

} // namespace

bool is_adts_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::vector<uint8_t> head(65536);
    in.read(reinterpret_cast<char*>(head.data()), static_cast<std::streamsize>(head.size()));
    const std::size_t n = static_cast<std::size_t>(in.gcount());
    if (n < 7) return false;

    std::size_t pos = skip_id3v2(head.data(), n);
    if (pos >= n) {
        // id3v2 larger than 64 KiB: seek past it
        in.clear();
        std::vector<uint8_t> hdr(10);
        in.seekg(0);
        std::size_t tag_pos = 0;
        while (true) {
            in.seekg(static_cast<std::streamoff>(tag_pos));
            in.read(reinterpret_cast<char*>(hdr.data()), 10);
            if (in.gcount() != 10 || std::memcmp(hdr.data(), "ID3", 3) != 0) break;
            if (((static_cast<unsigned>(hdr[6]) | static_cast<unsigned>(hdr[7]) |
                  static_cast<unsigned>(hdr[8]) | static_cast<unsigned>(hdr[9])) & 0x80u) != 0u) return false;
            const std::size_t tag_len =
                (static_cast<std::size_t>(hdr[6]) << 21u) |
                (static_cast<std::size_t>(hdr[7]) << 14u) |
                (static_cast<std::size_t>(hdr[8]) << 7u) |
                static_cast<std::size_t>(hdr[9]);
            const std::size_t footer = (hdr[5] & 0x10u) ? 10u : 0u;
            tag_pos += 10u + tag_len + footer;
        }
        in.clear();
        in.seekg(static_cast<std::streamoff>(tag_pos));
        in.read(reinterpret_cast<char*>(head.data()), static_cast<std::streamsize>(head.size()));
        const std::size_t m = static_cast<std::size_t>(in.gcount());
        if (m < 7) return false;
        AdtsFrameRef r1;
        if (!parse_adts_header(head.data(), m, r1, 0)) return false;
        if (r1.frame_len == m) return true;
        AdtsFrameRef r2;
        return parse_adts_header(head.data() + r1.frame_len, m - r1.frame_len, r2, r1.frame_len);
    }

    AdtsFrameRef r1;
    if (!parse_adts_header(head.data() + pos, n - pos, r1, pos)) return false;
    if (pos + r1.frame_len == n) return true;
    AdtsFrameRef r2;
    return parse_adts_header(head.data() + pos + r1.frame_len, n - pos - r1.frame_len, r2, pos + r1.frame_len);
}

bool pack_adts_file(const std::filesystem::path& input,
                    const std::filesystem::path& output,
                    const Config& cfg,
                    Messages& msg,
                    Stats* out_stats) {
    std::vector<uint8_t> data;
    if (!read_all_bytes(input, data)) {
        msg.report(MessageLevel::error, "cannot read " + input.u8string());
        return false;
    }

    AdtsLayout layout;
    std::string err;
    if (!scan_adts_buffer(data.data(), data.size(), layout, err)) {
        msg.report(MessageLevel::warning, "damaged ADTS (" + err + "): " + input.u8string());
        return false;
    }
    if (id3v2_has_c2pa(data.data(), layout.head_tag_end)) {
        msg.report(MessageLevel::warning, "ADTS contains C2PA manifest in ID3v2, left untouched: " + input.u8string());
        return false;
    }

    const std::size_t n_frames = layout.frames.size();
    std::vector<std::vector<uint8_t>> out_frames(n_frames);
    constexpr std::size_t kBatch = 256;
    const std::size_t n_batches = (n_frames + kBatch - 1u) / kBatch;
    std::vector<Stats> batch_stats(n_batches);

    run_parallel(n_batches, cfg, [&](std::size_t b) {
        const std::size_t lo = b * kBatch;
        const std::size_t hi = std::min(lo + kBatch, n_frames);
        auto& bs = batch_stats[b];
        for (std::size_t i = lo; i < hi; ++i) {
            const auto& f = layout.frames[i];
            const uint8_t* fptr = data.data() + f.offset;
            bs.frames_total++;

            if (f.profile != 1 || f.num_rdb != 0) {
                bs.frames_skipped++;
                out_frames[i].assign(fptr, fptr + f.frame_len);
                continue;
            }

            const uint8_t* payload = fptr + f.hdr_len;
            const std::size_t payload_len = f.frame_len - f.hdr_len;
            const bool keep_frame_crc = !f.protection_absent && cfg.keep_crc;

            // only rewrite a crc-protected frame when its original crc matches iso/iec 13818-7
            if (keep_frame_crc) {
                uint16_t orig_crc = 0;
                const uint16_t stored_crc = read_be16(fptr + 7);
                if (!compute_adts_crc16(fptr, payload, payload_len, f.sf_idx, orig_crc) ||
                    orig_crc != stored_crc) {
                    bs.frames_skipped++;
                    out_frames[i].assign(fptr, fptr + f.frame_len);
                    continue;
                }
            }

            FrameResult fr = pack_frame(payload, payload_len, f.sf_idx, cfg);
            if (!fr.parsed) {
                bs.frames_skipped++;
                out_frames[i].assign(fptr, fptr + f.frame_len);
                continue;
            }

            bs.frames_parsed++;
            bs.fil_saved_bits += fr.fil_saved_bits;
            bs.dp_saved_bits += fr.dp_saved_bits;
            bs.sfb_saved_bits += fr.sfb_saved_bits;
            bs.tns_saved_bits += fr.tns_saved_bits;
            bs.gg_saved_bits += fr.gg_saved_bits;
            bs.cw_saved_bits += fr.cw_saved_bits;
            bs.ms_saved_bits += fr.ms_saved_bits;
            bs.group_merge_saved_bits += fr.group_merge_saved_bits;
            bs.sbr_fil_preserved += fr.sbr_fil_preserved;

            const bool strip_crc = !f.protection_absent && !cfg.keep_crc;
            const std::size_t new_hdr_len = keep_frame_crc ? 9u : 7u;
            const std::size_t new_len = new_hdr_len + fr.data.size();
            if (new_len >= f.frame_len || new_len > 8191u) {
                out_frames[i].assign(fptr, fptr + f.frame_len);
                continue;
            }

            std::vector<uint8_t> cand(new_len);
            build_adts_header(cand.data(), fptr, new_len, strip_crc);
            if (keep_frame_crc) {
                uint16_t new_crc = 0;
                if (!compute_adts_crc16(cand.data(), fr.data.data(), fr.data.size(), f.sf_idx, new_crc)) {
                    out_frames[i].assign(fptr, fptr + f.frame_len);
                    continue;
                }
                cand[7] = static_cast<uint8_t>((static_cast<unsigned>(new_crc) >> 8u) & 0xFFu);
                cand[8] = static_cast<uint8_t>(new_crc & 0xFFu);
            }
            std::memcpy(cand.data() + new_hdr_len, fr.data.data(), fr.data.size());
            bs.frames_shrunk++;
            out_frames[i] = std::move(cand);
        }
    });

    Stats st;
    st.format = ContainerFormat::adts;
    st.input_bytes = data.size();
    st.aac_tracks = 1;
    for (const auto& bs : batch_stats) {
        st.frames_total += bs.frames_total;
        st.frames_parsed += bs.frames_parsed;
        st.frames_shrunk += bs.frames_shrunk;
        st.frames_skipped += bs.frames_skipped;
        st.fil_saved_bits += bs.fil_saved_bits;
        st.dp_saved_bits += bs.dp_saved_bits;
        st.sfb_saved_bits += bs.sfb_saved_bits;
        st.tns_saved_bits += bs.tns_saved_bits;
        st.gg_saved_bits += bs.gg_saved_bits;
        st.cw_saved_bits += bs.cw_saved_bits;
        st.ms_saved_bits += bs.ms_saved_bits;
        st.group_merge_saved_bits += bs.group_merge_saved_bits;
        st.sbr_fil_preserved += bs.sbr_fil_preserved;
    }

    const std::size_t tail_len = data.size() - layout.tail_tag_start;
    uint64_t new_total = layout.head_tag_end + tail_len;
    for (const auto& f : out_frames) new_total += f.size();

    if (new_total >= data.size()) {
        st.output_bytes = data.size();
        std::error_code eq_ec;
        const bool same = (input == output) || std::filesystem::equivalent(input, output, eq_ec);
        if (!same) {
            std::error_code ec;
            std::filesystem::copy_file(input, output, std::filesystem::copy_options::overwrite_existing, ec);
            if (ec) {
                msg.report(MessageLevel::error, "cannot copy unchanged file to " + output.u8string());
                return false;
            }
        }
        if (out_stats) *out_stats = st;
        return true;
    }

    std::vector<uint8_t> head(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(layout.head_tag_end));
    if (!atomic_write_bytes(output, head, out_frames, data.data() + layout.tail_tag_start, tail_len, err)) {
        msg.report(MessageLevel::error, err + ": " + output.u8string());
        return false;
    }

    st.output_bytes = new_total;
    if (out_stats) *out_stats = st;
    return true;
}

bool verify_adts_equal(const std::filesystem::path& a,
                       const std::filesystem::path& b,
                       const Config& cfg,
                       Messages& msg) {
    std::ifstream fa_in(a, std::ios::binary | std::ios::ate);
    std::ifstream fb_in(b, std::ios::binary | std::ios::ate);
    if (!fa_in || !fb_in) {
        msg.report(MessageLevel::error, "verify_equal: cannot read ADTS input");
        return false;
    }
    const std::streampos end_a = fa_in.tellg();
    const std::streampos end_b = fb_in.tellg();
    if (end_a <= 0 || end_b <= 0) return false;
    const uint64_t size_a = static_cast<uint64_t>(end_a);
    const uint64_t size_b = static_cast<uint64_t>(end_b);

    uint64_t head_a = 0, head_b = 0;
    if (!skip_id3v2_stream(fa_in, size_a, head_a) || !skip_id3v2_stream(fb_in, size_b, head_b)) {
        return false;
    }
    if (head_a != head_b || !stream_compare_range_adts(fa_in, 0u, fb_in, 0u, head_a)) {
        return false;
    }

    bool c2pa_a = false, c2pa_b = false;
    if (!id3v2_has_c2pa_stream(fa_in, head_a, c2pa_a) || !id3v2_has_c2pa_stream(fb_in, head_b, c2pa_b)) {
        return false;
    }
    const bool must_be_exact = c2pa_a || c2pa_b;
    if (must_be_exact && size_a != size_b) return false;

    uint64_t tail_a = 0, tail_b = 0;
    if (!find_tail_tags_stream(fa_in, head_a, size_a, tail_a) ||
        !find_tail_tags_stream(fb_in, head_b, size_b, tail_b)) {
        return false;
    }
    const uint64_t tlen_a = size_a - tail_a;
    const uint64_t tlen_b = size_b - tail_b;
    if (tlen_a != tlen_b || !stream_compare_range_adts(fa_in, tail_a, fb_in, tail_b, tlen_a)) {
        return false;
    }

    SeqAdtsReader ra(fa_in, head_a, tail_a);
    SeqAdtsReader rb(fb_in, head_b, tail_b);

    constexpr std::size_t kWindowFrames = 8192;
    constexpr std::size_t kSubBatch = 128;
    struct FramePair {
        AdtsFrameRef fa;
        AdtsFrameRef fb;
        std::size_t off_a = 0;
        std::size_t off_b = 0;
    };
    std::vector<FramePair> batch;
    std::vector<uint8_t> slab_a;
    std::vector<uint8_t> slab_b;
    batch.reserve(kWindowFrames);
    uint64_t total_frames = 0;

    while (!ra.eof() && !rb.eof()) {
        batch.clear();
        slab_a.clear();
        slab_b.clear();
        while (!ra.eof() && !rb.eof() && batch.size() < kWindowFrames) {
            FramePair fp;
            if (!ra.next_frame(fp.fa, slab_a, fp.off_a) || !rb.next_frame(fp.fb, slab_b, fp.off_b)) {
                return false;
            }
            batch.push_back(fp);
        }
        total_frames += batch.size();

        const std::size_t n_sub = (batch.size() + kSubBatch - 1u) / kSubBatch;
        std::atomic<bool> ok{true};
        run_parallel(n_sub, cfg, [&](std::size_t b_idx) {
            if (!ok.load(std::memory_order_relaxed)) return;
            const std::size_t lo = b_idx * kSubBatch;
            const std::size_t hi = std::min(lo + kSubBatch, batch.size());
            for (std::size_t i = lo; i < hi; ++i) {
                if (!ok.load(std::memory_order_relaxed)) return;
                const auto& fp = batch[i];
                const auto& fa = fp.fa;
                const auto& fb = fp.fb;
                if (fa.profile != fb.profile || fa.sf_idx != fb.sf_idx ||
                    fa.chan_cfg != fb.chan_cfg || fa.num_rdb != fb.num_rdb) {
                    ok.store(false, std::memory_order_relaxed);
                    return;
                }
                const uint8_t* fa_ptr = slab_a.data() + fp.off_a;
                const uint8_t* fb_ptr = slab_b.data() + fp.off_b;
                if (must_be_exact) {
                    if (fa.frame_len != fb.frame_len || std::memcmp(fa_ptr, fb_ptr, fa.frame_len) != 0) {
                        ok.store(false, std::memory_order_relaxed);
                        return;
                    }
                    continue;
                }
                const uint8_t* pa = fa_ptr + fa.hdr_len;
                const uint8_t* pb = fb_ptr + fb.hdr_len;
                const std::size_t sa = fa.frame_len - fa.hdr_len;
                const std::size_t sb = fb.frame_len - fb.hdr_len;
                if (fa.num_rdb != 0 || fa.profile != 1) {
                    if (sa != sb || (sa > 0u && std::memcmp(pa, pb, sa) != 0)) {
                        ok.store(false, std::memory_order_relaxed);
                        return;
                    }
                } else {
                    if (!verify_frame_equal(pa, sa, pb, sb, fa.sf_idx)) {
                        ok.store(false, std::memory_order_relaxed);
                        return;
                    }
                    if (!fb.protection_absent &&
                        (fa.frame_len != fb.frame_len || std::memcmp(fa_ptr, fb_ptr, fa.frame_len) != 0)) {
                        uint16_t calc_crc = 0;
                        if (!compute_adts_crc16(fb_ptr, pb, sb, fb.sf_idx, calc_crc) ||
                            calc_crc != read_be16(fb_ptr + 7)) {
                            ok.store(false, std::memory_order_relaxed);
                            return;
                        }
                    }
                }
            }
        });
        if (!ok.load(std::memory_order_relaxed)) return false;
    }

    return total_frames > 0u && ra.eof() && rb.eof();
}

} // namespace aacpacker::detail
