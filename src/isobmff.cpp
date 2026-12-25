#include "isobmff.hpp"
#include "bitstream.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <fstream>
#include <limits>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace aacpacker::detail {

namespace {

constexpr int kMaxBoxDepth = 16;
constexpr uint64_t kMaxMoovBytes = 256ULL * 1024ULL * 1024ULL;
constexpr std::size_t kStreamBufBytes = 1024u * 1024u;

struct Box {
    char fourcc[4]{};
    uint64_t start = 0;
    uint64_t header_size = 0;
    uint64_t total_size = 0;
    bool explicit_size = true;

    bool is(const char (&tag)[5]) const {
        return std::memcmp(fourcc, tag, 4) == 0;
    }
    uint64_t payload_start() const { return start + header_size; }
    uint64_t payload_size() const { return total_size > header_size ? total_size - header_size : 0; }
    uint64_t end() const { return start + total_size; }
};

constexpr uint8_t kC2paUuid[16] = {
    0xD8u, 0xFEu, 0xC3u, 0xD6u, 0x1Bu, 0x0Eu, 0x48u, 0x3Cu,
    0x92u, 0x97u, 0x58u, 0x28u, 0x87u, 0x7Eu, 0xC4u, 0x81u
};

enum class UnsafeKind : uint8_t { none, unknown_stco, iloc, offsets, c2pa };

bool is_padding_box(const Box& b) {
    return b.is("free") || b.is("skip") || b.is("wide");
}

bool is_all_zero_mem(const uint8_t* p, uint64_t len) {
    for (uint64_t i = 0; i < len; ++i) {
        if (p[i] != 0u) return false;
    }
    return true;
}

bool is_all_zero_stream(std::ifstream& in, uint64_t start, uint64_t len) {
    if (len == 0u) return true;
    in.clear();
    in.seekg(static_cast<std::streamoff>(start));
    std::array<uint8_t, 65536> buf{};
    uint64_t left = len;
    while (left > 0u) {
        const std::size_t n = static_cast<std::size_t>(std::min<uint64_t>(left, buf.size()));
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(n));
        if (!in) return false;
        for (std::size_t i = 0; i < n; ++i) {
            if (buf[i] != 0u) return false;
        }
        left -= n;
    }
    return true;
}

bool is_zero_padding_mem(const uint8_t* base, uint64_t base_off, const Box& b) {
    return is_padding_box(b) && is_all_zero_mem(base + (b.payload_start() - base_off), b.payload_size());
}

bool is_zero_padding_stream(std::ifstream& in, const Box& b) {
    return is_padding_box(b) && is_all_zero_stream(in, b.payload_start(), b.payload_size());
}

bool is_c2pa_uuid_stream(std::ifstream& in, const Box& b) {
    if (!b.is("uuid") || b.payload_size() < 16u) return false;
    uint8_t u[16]{};
    in.clear();
    in.seekg(static_cast<std::streamoff>(b.payload_start()));
    in.read(reinterpret_cast<char*>(u), 16);
    return static_cast<bool>(in) && std::memcmp(u, kC2paUuid, 16u) == 0;
}

const char* unsafe_kind_reason(UnsafeKind kind) {
    switch (kind) {
        case UnsafeKind::unknown_stco: return "chunk offset table outside parsed sample table";
        case UnsafeKind::iloc: return "iloc item offsets";
        case UnsafeKind::offsets: return "unsupported offset-dependent box (gps/saio/cmov/tfra)";
        case UnsafeKind::c2pa: return "C2PA manifest";
        case UnsafeKind::none: break;
    }
    return "unsupported container structure";
}

bool parse_boxes_stream(std::ifstream& in, uint64_t range_start, uint64_t range_end,
                        std::vector<Box>& out, std::string& err) {
    out.clear();
    uint64_t pos = range_start;
    while (pos + 8 <= range_end) {
        uint8_t hdr[16];
        in.seekg(static_cast<std::streamoff>(pos));
        in.read(reinterpret_cast<char*>(hdr), 8);
        if (!in) { err = "truncated box header"; return false; }

        Box box;
        box.start = pos;
        const uint32_t size32 = read_be32(hdr);
        std::memcpy(box.fourcc, hdr + 4, 4);

        if (size32 == 1u) {
            if (pos + 16 > range_end) { err = "truncated largesize box header"; return false; }
            in.read(reinterpret_cast<char*>(hdr + 8), 8);
            if (!in) { err = "truncated largesize box header"; return false; }
            box.header_size = 16;
            box.total_size = read_be64(hdr + 8);
        } else if (size32 == 0u) {
            box.header_size = 8;
            box.total_size = range_end - pos;
            box.explicit_size = false;
        } else {
            box.header_size = 8;
            box.total_size = size32;
        }

        if (box.total_size < box.header_size || box.total_size > range_end - pos) {
            err = "box size out of range";
            return false;
        }
        out.push_back(box);
        pos += box.total_size;
        if (!box.explicit_size) break;
    }
    return pos == range_end;
}

bool parse_boxes_mem(const uint8_t* base, uint64_t base_file_off,
                     uint64_t range_start, uint64_t range_end,
                     std::vector<Box>& out) {
    out.clear();
    uint64_t pos = range_start;
    while (pos + 8 <= range_end) {
        const uint8_t* p = base + (pos - base_file_off);
        Box box;
        box.start = pos;
        const uint32_t size32 = read_be32(p);
        std::memcpy(box.fourcc, p + 4, 4);
        if (size32 == 1u) {
            if (pos + 16 > range_end) return false;
            box.header_size = 16;
            box.total_size = read_be64(p + 8);
        } else if (size32 == 0u) {
            box.header_size = 8;
            box.total_size = range_end - pos;
            box.explicit_size = false;
        } else {
            box.header_size = 8;
            box.total_size = size32;
        }
        if (box.total_size < box.header_size || box.total_size > range_end - pos) return false;
        out.push_back(box);
        pos += box.total_size;
        if (!box.explicit_size) break;
    }
    return pos == range_end;
}

// iso/iec 14496-1 expandable descriptor length (1..4 bytes)
bool read_esds_len(const uint8_t* p, std::size_t end, std::size_t& pos, std::size_t& len_out) {
    len_out = 0;
    for (int i = 0; i < 4; ++i) {
        if (pos >= end) return false;
        const uint8_t b = p[pos++];
        len_out = (len_out << 7u) | static_cast<std::size_t>(b & 0x7Fu);
        if ((b & 0x80u) == 0) return true;
    }
    return false;
}

bool parse_audio_specific_config(const uint8_t* asc, std::size_t len, int& out_sf_idx) {
    if (len < 2) return false;
    BitReader br(asc, len);
    auto read_aot = [&]() -> int {
        int aot = static_cast<int>(br.read(5));
        if (aot == 31) aot = 32 + static_cast<int>(br.read(6));
        return aot;
    };

    int aot = read_aot();
    const int base_sf_idx = static_cast<int>(br.read(4));
    if (br.error || base_sf_idx > 12) return false;
    const int chan_cfg = static_cast<int>(br.read(4));
    (void)chan_cfg;

    if (aot == 5 || aot == 29) {
        // explicit sbr/ps: core raw_data_block uses base_sf_idx
        const int ext_sf_idx = static_cast<int>(br.read(4));
        if (ext_sf_idx == 15) (void)br.read(24);
        aot = read_aot();
    }
    if (br.error || aot != 2) return false;

    // gaspecificconfig: require 1024-sample frames and no core dependency
    const uint32_t frame_length_flag = br.read1();
    const uint32_t depends_on_core = br.read1();
    if (br.error || frame_length_flag != 0u || depends_on_core != 0u) return false;

    out_sf_idx = base_sf_idx;
    return true;
}

bool parse_esds_box(const uint8_t* payload, std::size_t size, int& out_sf_idx) {
    if (size < 8) return false;
    std::size_t pos = 4; // version + flags
    while (pos < size) {
        const uint8_t tag = payload[pos++];
        std::size_t dlen = 0;
        if (!read_esds_len(payload, size, pos, dlen) || dlen > size - pos) return false;
        const std::size_t dend = pos + dlen;
        if (tag == 0x03u) {
            if (pos + 3 > dend) return false;
            pos += 2; // es_id
            const uint8_t flags = payload[pos++];
            if (flags & 0x80u) { if (pos + 2 > dend) return false; pos += 2; }
            if (flags & 0x40u) {
                if (pos >= dend) return false;
                const std::size_t ulen = payload[pos++];
                if (pos + ulen > dend) return false;
                pos += ulen;
            }
            if (flags & 0x20u) { if (pos + 2 > dend) return false; pos += 2; }
            continue;
        }
        if (tag == 0x04u) {
            if (pos + 13 > dend) return false;
            const uint8_t obj_type = payload[pos];
            if (obj_type != 0x40u) return false; // mpeg-4 audio
            pos += 13;
            continue;
        }
        if (tag == 0x05u) {
            return parse_audio_specific_config(payload + pos, dlen, out_sf_idx);
        }
        pos = dend;
    }
    return false;
}

bool probe_mp4a_aac(const uint8_t* stsd_payload, std::size_t stsd_size,
                    int& out_sf_idx, bool& out_encrypted) {
    out_encrypted = false;
    if (stsd_size < 16) return false;
    const uint32_t entry_count = read_be32(stsd_payload + 4);
    if (entry_count != 1u) return false;
    const uint32_t entry_size = read_be32(stsd_payload + 8);
    if (entry_size < 16u || 8u + entry_size > stsd_size) return false;
    const uint8_t* entry = stsd_payload + 8;
    if (std::memcmp(entry + 4, "enca", 4) == 0 || std::memcmp(entry + 4, "encv", 4) == 0) {
        out_encrypted = true;
        return false;
    }
    if (std::memcmp(entry + 4, "mp4a", 4) != 0) return false;
    if (entry_size < 36u) return false;

    // sound sample entry header: 36 bytes (v0), 52 bytes (qt v1), 72 bytes (qt v2)
    const uint16_t version = read_be16(entry + 16);
    std::size_t child_off = 36u;
    if (version == 1u) child_off = 52u;
    else if (version == 2u) child_off = 72u;
    else if (version != 0u) return false;
    if (child_off > entry_size) return false;

    std::vector<Box> children;
    if (!parse_boxes_mem(entry, 0, child_off, entry_size, children)) return false;
    for (const auto& c : children) {
        if (c.is("esds")) {
            return parse_esds_box(entry + c.payload_start(), static_cast<std::size_t>(c.payload_size()), out_sf_idx);
        }
        if (c.is("wave")) {
            std::vector<Box> wch;
            if (parse_boxes_mem(entry, 0, c.payload_start(), c.end(), wch)) {
                for (const auto& wc : wch) {
                    if (wc.is("esds")) {
                        return parse_esds_box(entry + wc.payload_start(),
                                              static_cast<std::size_t>(wc.payload_size()), out_sf_idx);
                    }
                }
            }
        }
    }
    return false;
}

struct StscEntry {
    uint32_t first_chunk = 0; // 1-based
    uint32_t samples_per_chunk = 0;
    uint32_t sample_desc_idx = 0;
};

struct TrackInfo {
    bool is_aac = false;
    int sf_idx = -1;
    bool is_hint = false;
    bool has_stz2 = false;
    bool has_saio = false;
    bool external_dref = false;
    bool encrypted = false;

    uint32_t const_sample_size = 0;
    uint32_t sample_count = 0;
    uint64_t stsz_entries_rel = 0; // offset inside moov buffer
    std::vector<uint32_t> sample_sizes;

    bool co64 = false;
    bool has_dup_stco = false;
    uint64_t stco_type_pos = 0;    // absolute file offset of stco/co64 fourcc
    uint64_t stco_entries_rel = 0; // offset inside moov buffer
    std::vector<uint64_t> chunk_offsets;

    std::vector<StscEntry> stsc;
};

struct ChunkRef {
    std::size_t track_idx = 0;
    std::size_t chunk_idx = 0;
    std::size_t mdat_idx = 0;
    uint64_t orig_offset = 0;
    uint64_t orig_size = 0;
    uint32_t first_sample = 0;
    uint32_t sample_count = 0;
    uint64_t new_offset = 0;
    uint64_t new_size = 0;
};

struct MoovStripPlan {
    std::vector<std::pair<uint64_t, uint64_t>> removed; // (rel_start, len) inside moov
    std::vector<uint64_t> prefix_len;
    std::map<uint64_t, uint64_t> dec_by_rel;
    std::map<uint64_t, Box> box_by_rel;

    void finalize() {
        std::sort(removed.begin(), removed.end());
        prefix_len.resize(removed.size() + 1u);
        prefix_len[0] = 0;
        for (std::size_t i = 0; i < removed.size(); ++i) {
            prefix_len[i + 1u] = prefix_len[i] + removed[i].second;
        }
    }

    [[nodiscard]] uint64_t shift(uint64_t rel_pos) const {
        if (removed.empty()) return rel_pos;
        const auto it = std::lower_bound(
            removed.begin(), removed.end(), rel_pos,
            [](const std::pair<uint64_t, uint64_t>& entry, uint64_t pos) { return entry.first < pos; });
        const std::size_t idx = static_cast<std::size_t>(it - removed.begin());
        return rel_pos - prefix_len[idx];
    }
};

void collect_moov_padding(const uint8_t* moov_data, uint64_t moov_start,
                          const Box& parent, uint64_t child_start,
                          std::vector<Box>& ancestors, MoovStripPlan& plan, int depth) {
    if (depth > kMaxBoxDepth) return;
    std::vector<Box> children;
    if (!parse_boxes_mem(moov_data, moov_start, child_start, parent.end(), children)) return;

    for (const auto& c : children) {
        if (is_zero_padding_mem(moov_data, moov_start, c)) {
            plan.removed.emplace_back(c.start - moov_start, c.total_size);
            for (const auto& anc : ancestors) {
                const uint64_t rel = anc.start - moov_start;
                plan.dec_by_rel[rel] += c.total_size;
                plan.box_by_rel.emplace(rel, anc);
            }
        } else if (c.is("trak") || c.is("mdia") || c.is("minf") || c.is("udta")) {
            ancestors.push_back(c);
            collect_moov_padding(moov_data, moov_start, c, c.payload_start(), ancestors, plan, depth + 1);
            ancestors.pop_back();
        } else if (c.is("meta") && c.payload_size() >= 12) {
            // meta is a fullbox in iso mp4 (4-byte version+flags == 0) or direct container in qt
            const uint8_t* mp = moov_data + (c.payload_start() - moov_start);
            std::vector<Box> probe;
            if (read_be32(mp) == 0u &&
                parse_boxes_mem(moov_data, moov_start, c.payload_start() + 4, c.end(), probe)) {
                ancestors.push_back(c);
                collect_moov_padding(moov_data, moov_start, c, c.payload_start() + 4, ancestors, plan, depth + 1);
                ancestors.pop_back();
            } else if (parse_boxes_mem(moov_data, moov_start, c.payload_start(), c.end(), probe)) {
                ancestors.push_back(c);
                collect_moov_padding(moov_data, moov_start, c, c.payload_start(), ancestors, plan, depth + 1);
                ancestors.pop_back();
            }
        }
    }
}

// scans raw non-mdat bytes for unparsed offset tables, fixed-offset boxes, or c2pa uuids
UnsafeKind scan_unknown_offsets_mem(const uint8_t* data, std::size_t size,
                                    uint64_t origin, uint64_t region_end, uint64_t file_size,
                                    const std::vector<uint64_t>& known_stco) {
    for (std::size_t i = 4; i + 4u <= size; ++i) {
        const uint8_t* t = data + i;
        const uint8_t c0 = *t;
        if (c0 != 's' && c0 != 'c' && c0 != 'i' && c0 != 'g' && c0 != 't' && c0 != 'u') continue;
        const auto is = [t](const char (&tag)[5]) { return std::memcmp(t, tag, 4) == 0; };
        const uint64_t file_pos = origin + i;
        const uint64_t left = region_end - file_pos;
        const uint32_t len = read_be32(t - 4);

        const bool is_co64 = is("co64");
        if (is_co64 || is("stco")) {
            const std::size_t count_off = (len == 1u) ? 16u : 8u;
            const std::size_t entries_off = count_off + 4u;
            if (i + entries_off > size) continue;
            const uint64_t entries_pos = file_pos + entries_off;
            if (entries_pos > file_size) continue;
            const uint64_t count = read_be32(t + count_off);
            const uint64_t width = is_co64 ? 8u : 4u;
            if (count == 0u || count > (file_size - entries_pos) / width) continue;
            if (!std::binary_search(known_stco.begin(), known_stco.end(), file_pos)) {
                return UnsafeKind::unknown_stco;
            }
        } else if (is("iloc") || is("saio") || is("gps ") || is("gps0") || is("cmov") || is("tfra")) {
            if (len == 1u) {
                if (i + 12u > size) continue;
                const uint64_t len64 = read_be64(t + 4);
                if (len64 < 16u || len64 - 4u > left) continue;
            } else if (len != 0u && (len < 8u || len - 4u > left)) {
                continue;
            }
            return is("iloc") ? UnsafeKind::iloc : UnsafeKind::offsets;
        } else if (is("uuid")) {
            if (len == 1u) {
                if (i + 28u > size) continue;
                const uint64_t len64 = read_be64(t + 4);
                if (len64 < 32u || len64 - 4u > left) continue;
                if (std::memcmp(t + 12, kC2paUuid, 16u) == 0) return UnsafeKind::c2pa;
            } else {
                if (i + 20u > size) continue;
                if (len != 0u && (len < 24u || len - 4u > left)) continue;
                if (std::memcmp(t + 4, kC2paUuid, 16u) == 0) return UnsafeKind::c2pa;
            }
        }
    }
    return UnsafeKind::none;
}

UnsafeKind scan_unknown_offsets_stream(std::ifstream& in, const Box& b, uint64_t file_size, bool& read_ok) {
    constexpr std::size_t kOverlap = 36;
    std::vector<uint8_t> buf;
    uint64_t pos = b.start;
    read_ok = true;
    while (pos < b.end()) {
        const std::size_t n = static_cast<std::size_t>(std::min<uint64_t>(b.end() - pos, kStreamBufBytes));
        buf.resize(n);
        in.clear();
        in.seekg(static_cast<std::streamoff>(pos));
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(n));
        if (!in) {
            read_ok = false;
            return UnsafeKind::none;
        }
        const UnsafeKind hit = scan_unknown_offsets_mem(buf.data(), n, pos, b.end(), file_size, {});
        if (hit != UnsafeKind::none) return hit;
        if (pos + n >= b.end()) break;
        pos += n - kOverlap;
    }
    return UnsafeKind::none;
}

bool parse_track(const uint8_t* moov_data, uint64_t moov_start, const Box& trak,
                 TrackInfo& tr, std::string& err) {
    std::vector<Box> trak_ch;
    if (!parse_boxes_mem(moov_data, moov_start, trak.payload_start(), trak.end(), trak_ch)) {
        err = "malformed trak";
        return false;
    }
    for (const auto& tc : trak_ch) {
        if (!tc.is("mdia")) continue;
        std::vector<Box> mdia_ch;
        if (!parse_boxes_mem(moov_data, moov_start, tc.payload_start(), tc.end(), mdia_ch)) {
            err = "malformed mdia";
            return false;
        }
        for (const auto& mc : mdia_ch) {
            if (mc.is("hdlr") && mc.payload_size() >= 12u) {
                const uint8_t* hp = moov_data + (mc.payload_start() - moov_start);
                if (std::memcmp(hp + 8, "hint", 4) == 0) tr.is_hint = true;
                continue;
            }
            if (!mc.is("minf")) continue;
            std::vector<Box> minf_ch;
            if (!parse_boxes_mem(moov_data, moov_start, mc.payload_start(), mc.end(), minf_ch)) {
                err = "malformed minf";
                return false;
            }
            for (const auto& mnc : minf_ch) {
                if (mnc.is("dinf")) {
                    std::vector<Box> dinf_ch;
                    if (parse_boxes_mem(moov_data, moov_start, mnc.payload_start(), mnc.end(), dinf_ch)) {
                        for (const auto& dc : dinf_ch) {
                            if (dc.is("dref") && dc.payload_size() >= 8) {
                                const uint8_t* dp = moov_data + (dc.payload_start() - moov_start);
                                const uint32_t cnt = read_be32(dp + 4);
                                std::vector<Box> refs;
                                if (!parse_boxes_mem(moov_data, moov_start, dc.payload_start() + 8, dc.end(), refs) ||
                                    refs.size() != cnt) {
                                    tr.external_dref = true;
                                } else {
                                    for (const auto& r : refs) {
                                        if (r.payload_size() < 4) { tr.external_dref = true; break; }
                                        const uint8_t* rp = moov_data + (r.payload_start() - moov_start);
                                        if ((read_be32(rp) & 1u) == 0u) tr.external_dref = true;
                                    }
                                }
                            }
                        }
                    }
                    continue;
                }
                if (!mnc.is("stbl")) continue;
                std::vector<Box> stbl_ch;
                if (!parse_boxes_mem(moov_data, moov_start, mnc.payload_start(), mnc.end(), stbl_ch)) {
                    err = "malformed stbl";
                    return false;
                }
                for (const auto& sc : stbl_ch) {
                    const uint8_t* sp = moov_data + (sc.payload_start() - moov_start);
                    const uint64_t plen = sc.payload_size();
                    if (sc.is("saio")) {
                        tr.has_saio = true;
                    } else if (sc.is("stz2")) {
                        tr.has_stz2 = true;
                    } else if (sc.is("stsd")) {
                        int sf_idx = -1;
                        bool enc = false;
                        if (probe_mp4a_aac(sp, static_cast<std::size_t>(plen), sf_idx, enc)) {
                            tr.is_aac = true;
                            tr.sf_idx = sf_idx;
                        }
                        if (enc) tr.encrypted = true;
                    } else if (sc.is("stsz")) {
                        if (plen < 12) { err = "truncated stsz"; return false; }
                        tr.const_sample_size = read_be32(sp + 4);
                        tr.sample_count = read_be32(sp + 8);
                        if (tr.const_sample_size == 0u) {
                            if (static_cast<uint64_t>(tr.sample_count) > (plen - 12u) / 4u) {
                                err = "stsz entry count out of range";
                                return false;
                            }
                            tr.stsz_entries_rel = (sc.payload_start() + 12u) - moov_start;
                            tr.sample_sizes.resize(tr.sample_count);
                            for (uint32_t i = 0; i < tr.sample_count; ++i) {
                                tr.sample_sizes[i] = read_be32(sp + 12u + static_cast<std::size_t>(i) * 4u);
                            }
                        }
                    } else if (sc.is("stsc")) {
                        if (plen < 8) { err = "truncated stsc"; return false; }
                        const uint32_t cnt = read_be32(sp + 4);
                        if (static_cast<uint64_t>(cnt) > (plen - 8u) / 12u) {
                            err = "stsc entry count out of range";
                            return false;
                        }
                        tr.stsc.resize(cnt);
                        for (uint32_t i = 0; i < cnt; ++i) {
                            const uint8_t* ep = sp + 8u + static_cast<std::size_t>(i) * 12u;
                            tr.stsc[i].first_chunk = read_be32(ep);
                            tr.stsc[i].samples_per_chunk = read_be32(ep + 4);
                            tr.stsc[i].sample_desc_idx = read_be32(ep + 8);
                            if (i > 0u && tr.stsc[i].first_chunk < tr.stsc[i - 1u].first_chunk) {
                                err = "unsorted stsc";
                                return false;
                            }
                        }
                    } else if (sc.is("stco") || sc.is("co64")) {
                        if (plen < 8) { err = "truncated stco/co64"; return false; }
                        if (tr.stco_type_pos != 0u) {
                            tr.has_dup_stco = true;
                            continue;
                        }
                        const bool is64 = sc.is("co64");
                        const uint32_t cnt = read_be32(sp + 4);
                        const uint64_t width = is64 ? 8u : 4u;
                        if (static_cast<uint64_t>(cnt) > (plen - 8u) / width) {
                            err = "stco/co64 entry count out of range";
                            return false;
                        }
                        tr.co64 = is64;
                        tr.stco_type_pos = sc.start + 4u;
                        tr.stco_entries_rel = (sc.payload_start() + 8u) - moov_start;
                        tr.chunk_offsets.resize(cnt);
                        for (uint32_t i = 0; i < cnt; ++i) {
                            const uint8_t* ep = sp + 8u + static_cast<std::size_t>(i) * width;
                            tr.chunk_offsets[i] = is64 ? read_be64(ep) : read_be32(ep);
                        }
                    }
                }
            }
        }
    }
    return true;
}

bool build_track_chunks(const std::vector<TrackInfo>& tracks,
                        const std::vector<Box>& mdats,
                        uint64_t file_size,
                        std::vector<ChunkRef>& chunks,
                        std::string& err) {
    chunks.clear();
    for (std::size_t ti = 0; ti < tracks.size(); ++ti) {
        const auto& tr = tracks[ti];
        if (tr.chunk_offsets.empty()) continue;
        if (tr.stsc.empty()) { err = "track has chunks but empty stsc"; return false; }

        uint32_t sample_cursor = 0;
        const std::size_t n_chunks = tr.chunk_offsets.size();
        std::size_t se = 0;
        for (std::size_t ci = 0; ci < n_chunks; ++ci) {
            const uint32_t chunk_num_1 = static_cast<uint32_t>(ci + 1u);
            // advance active stsc entry monotonically across chunks
            while (se + 1u < tr.stsc.size() && tr.stsc[se + 1u].first_chunk <= chunk_num_1) ++se;
            if (tr.stsc[se].first_chunk > chunk_num_1) { err = "invalid stsc first_chunk"; return false; }
            const uint32_t spc = tr.stsc[se].samples_per_chunk;
            if (static_cast<uint64_t>(sample_cursor) + spc > tr.sample_count) {
                err = "stsc sample count exceeds stsz";
                return false;
            }
            uint64_t bytes = 0;
            if (tr.const_sample_size > 0u) {
                bytes = static_cast<uint64_t>(spc) * tr.const_sample_size;
            } else {
                for (uint32_t k = 0; k < spc; ++k) bytes += tr.sample_sizes[sample_cursor + k];
            }

            const uint64_t off = tr.chunk_offsets[ci];
            if (off > file_size || bytes > file_size - off) {
                err = "chunk outside file";
                return false;
            }

            // mdats are sorted by ascending file offset
            std::size_t mdat_idx = mdats.size();
            if (!mdats.empty()) {
                const auto it = std::upper_bound(
                    mdats.begin(), mdats.end(), off,
                    [](uint64_t pos, const Box& b) { return pos < b.start; });
                if (it != mdats.begin()) {
                    const std::size_t mi = static_cast<std::size_t>((it - mdats.begin()) - 1);
                    if (off >= mdats[mi].payload_start() && off + bytes <= mdats[mi].end()) {
                        mdat_idx = mi;
                    } else if (mi > 0u && off >= mdats[mi - 1u].payload_start() &&
                               off + bytes <= mdats[mi - 1u].end()) {
                        mdat_idx = mi - 1u;
                    }
                }
            }
            if (mdat_idx == mdats.size()) {
                err = "chunk outside mdat";
                return false;
            }

            ChunkRef cr;
            cr.track_idx = ti;
            cr.chunk_idx = ci;
            cr.mdat_idx = mdat_idx;
            cr.orig_offset = off;
            cr.orig_size = bytes;
            cr.first_sample = sample_cursor;
            cr.sample_count = spc;
            cr.new_size = bytes;
            chunks.push_back(cr);
            sample_cursor += spc;
        }
        if (sample_cursor != tr.sample_count) {
            err = "stsc did not cover all samples";
            return false;
        }
    }

    std::sort(chunks.begin(), chunks.end(), [](const ChunkRef& a, const ChunkRef& b) {
        if (a.orig_offset != b.orig_offset) return a.orig_offset < b.orig_offset;
        return a.orig_size < b.orig_size;
    });
    for (std::size_t i = 1; i < chunks.size(); ++i) {
        if (chunks[i].orig_offset < chunks[i - 1].orig_offset + chunks[i - 1].orig_size) {
            err = "overlapping chunks in mdat";
            return false;
        }
    }
    return true;
}

bool stream_copy_range(std::ifstream& in, TempFile& out,
                       uint64_t start, uint64_t len, std::vector<char>& buf) {
    in.seekg(static_cast<std::streamoff>(start));
    uint64_t left = len;
    while (left > 0) {
        const std::size_t n = static_cast<std::size_t>(std::min<uint64_t>(left, buf.size()));
        in.read(buf.data(), static_cast<std::streamsize>(n));
        if (!in) return false;
        if (!out.write(buf.data(), n)) return false;
        left -= n;
    }
    return true;
}

bool stream_compare_range(std::ifstream& fa, uint64_t off_a,
                          std::ifstream& fb, uint64_t off_b,
                          uint64_t len, std::vector<char>& ba, std::vector<char>& bb) {
    fa.seekg(static_cast<std::streamoff>(off_a));
    fb.seekg(static_cast<std::streamoff>(off_b));
    uint64_t left = len;
    while (left > 0) {
        const std::size_t n = static_cast<std::size_t>(std::min<uint64_t>(left, ba.size()));
        fa.read(ba.data(), static_cast<std::streamsize>(n));
        fb.read(bb.data(), static_cast<std::streamsize>(n));
        if (!fa || !fb) return false;
        if (std::memcmp(ba.data(), bb.data(), n) != 0) return false;
        left -= n;
    }
    return true;
}

} // namespace

bool is_isobmff_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    uint8_t hdr[12]{};
    in.read(reinterpret_cast<char*>(hdr), 12);
    if (in.gcount() < 12) return false;
    const uint32_t sz = read_be32(hdr);
    if (sz != 1u && sz < 8u) return false;
    return std::memcmp(hdr + 4, "ftyp", 4) == 0 ||
           std::memcmp(hdr + 4, "moov", 4) == 0 ||
           std::memcmp(hdr + 4, "mdat", 4) == 0 ||
           std::memcmp(hdr + 4, "wide", 4) == 0 ||
           std::memcmp(hdr + 4, "free", 4) == 0;
}

bool pack_isobmff_file(const std::filesystem::path& input,
                       const std::filesystem::path& output,
                       const Config& cfg,
                       Messages& msg,
                       Stats* out_stats) {
    std::ifstream in(input, std::ios::binary | std::ios::ate);
    if (!in) {
        msg.report(MessageLevel::error, "cannot open " + input.u8string());
        return false;
    }
    const std::streampos end_pos = in.tellg();
    if (end_pos <= 0) {
        msg.report(MessageLevel::warning, "empty file: " + input.u8string());
        return false;
    }
    const uint64_t file_size = static_cast<uint64_t>(end_pos);
    in.seekg(0);

    std::vector<Box> top;
    std::string err;
    if (!parse_boxes_stream(in, 0, file_size, top, err)) {
        msg.report(MessageLevel::warning, "damaged ISOBMFF (" + err + "): " + input.u8string());
        return false;
    }

    int moov_idx = -1;
    std::vector<Box> mdats;
    std::vector<std::size_t> mdat_top_indices;
    std::vector<uint8_t> top_zero_pad(top.size(), 0);
    bool has_moof = false;
    bool has_c2pa = false;
    for (std::size_t i = 0; i < top.size(); ++i) {
        if (top[i].is("moof") || top[i].is("mfra") || top[i].is("sidx") || top[i].is("ssix")) {
            has_moof = true;
        } else if (top[i].is("moov")) {
            if (moov_idx >= 0) {
                msg.report(MessageLevel::warning, "multiple moov boxes, skipping: " + input.u8string());
                return false;
            }
            moov_idx = static_cast<int>(i);
        } else if (top[i].is("mdat")) {
            mdats.push_back(top[i]);
            mdat_top_indices.push_back(i);
        } else if (top[i].is("c2pa") || top[i].is("jumb") || is_c2pa_uuid_stream(in, top[i])) {
            has_c2pa = true;
        } else if (is_padding_box(top[i])) {
            top_zero_pad[i] = is_zero_padding_stream(in, top[i]) ? 1u : 0u;
        }
    }

    if (has_moof) {
        msg.report(MessageLevel::warning, "fragmented/indexed ISOBMFF (moof/sidx/mfra), left untouched: " + input.u8string());
        return false;
    }
    if (has_c2pa) {
        msg.report(MessageLevel::warning, "ISOBMFF contains C2PA manifest, left untouched: " + input.u8string());
        return false;
    }
    if (moov_idx < 0) {
        msg.report(MessageLevel::warning, "missing moov box: " + input.u8string());
        return false;
    }
    const Box& moov_box = top[static_cast<std::size_t>(moov_idx)];
    if (moov_box.total_size > kMaxMoovBytes) {
        msg.report(MessageLevel::warning, "moov box too large, skipping: " + input.u8string());
        return false;
    }

    std::vector<uint8_t> moov_orig(static_cast<std::size_t>(moov_box.total_size));
    in.clear();
    in.seekg(static_cast<std::streamoff>(moov_box.start));
    in.read(reinterpret_cast<char*>(moov_orig.data()), static_cast<std::streamsize>(moov_orig.size()));
    if (!in) {
        msg.report(MessageLevel::error, "cannot read moov from " + input.u8string());
        return false;
    }

    std::vector<Box> moov_children;
    if (!parse_boxes_mem(moov_orig.data(), moov_box.start, moov_box.payload_start(), moov_box.end(), moov_children)) {
        msg.report(MessageLevel::warning, "malformed moov box: " + input.u8string());
        return false;
    }

    std::vector<TrackInfo> tracks;
    for (const auto& mc : moov_children) {
        if (mc.is("cmov") || mc.is("mvex") || mc.is("rmra")) {
            msg.report(MessageLevel::warning, "unsupported moov box (cmov/mvex/rmra), skipping: " + input.u8string());
            return false;
        }
        if (mc.is("c2pa") || mc.is("jumb")) {
            msg.report(MessageLevel::warning, "ISOBMFF contains C2PA manifest, left untouched: " + input.u8string());
            return false;
        }
        if (!mc.is("trak")) continue;
        TrackInfo tr;
        if (!parse_track(moov_orig.data(), moov_box.start, mc, tr, err)) {
            msg.report(MessageLevel::warning, "damaged track (" + err + "): " + input.u8string());
            return false;
        }
        if (tr.has_dup_stco) {
            msg.report(MessageLevel::warning, "multiple stco/co64 boxes in track, skipping: " + input.u8string());
            return false;
        }
        if (tr.external_dref || tr.has_saio || tr.encrypted || tr.is_hint) {
            msg.report(MessageLevel::warning, "unsupported track feature (external dref/DRM/hint), skipping: " + input.u8string());
            return false;
        }
        // skip repacking aac tracks with constant sample size or stz2, still preserve them
        if (tr.is_aac && (tr.const_sample_size > 0u || tr.has_stz2)) tr.is_aac = false;
        tracks.push_back(std::move(tr));
    }

    // scan all non-mdat bytes that remain for unparsed offset tables, fixed offsets, or c2pa manifests
    std::vector<uint64_t> known_stco;
    known_stco.reserve(tracks.size());
    for (const auto& tr : tracks) {
        if (tr.stco_type_pos != 0u) known_stco.push_back(tr.stco_type_pos);
    }
    std::sort(known_stco.begin(), known_stco.end());

    const UnsafeKind moov_unsafe = scan_unknown_offsets_mem(
        moov_orig.data(), moov_orig.size(), moov_box.start, moov_box.end(), file_size, known_stco);
    if (moov_unsafe != UnsafeKind::none) {
        msg.report(MessageLevel::warning,
                   std::string("ISOBMFF contains ") + unsafe_kind_reason(moov_unsafe) +
                   ", left untouched: " + input.u8string());
        return false;
    }
    for (std::size_t i = 0; i < top.size(); ++i) {
        if (static_cast<int>(i) == moov_idx || top[i].is("mdat") || top_zero_pad[i]) continue;
        bool read_ok = true;
        const UnsafeKind top_unsafe = scan_unknown_offsets_stream(in, top[i], file_size, read_ok);
        if (!read_ok) {
            msg.report(MessageLevel::error, "cannot read ISOBMFF box from " + input.u8string());
            return false;
        }
        if (top_unsafe != UnsafeKind::none) {
            msg.report(MessageLevel::warning,
                       std::string("ISOBMFF contains ") + unsafe_kind_reason(top_unsafe) +
                       ", left untouched: " + input.u8string());
            return false;
        }
    }

    std::vector<ChunkRef> chunks;
    if (!build_track_chunks(tracks, mdats, file_size, chunks, err)) {
        msg.report(MessageLevel::warning, "unsupported ISOBMFF layout (" + err + "): " + input.u8string());
        return false;
    }

    // plan zero-only padding stripping inside moov and at top level
    MoovStripPlan moov_plan;
    uint64_t mp4_pad_bytes = 0;
    std::vector<uint8_t> strip_top(top.size(), 0);
    if (cfg.strip_mp4_padding) {
        std::vector<Box> ancestors = {moov_box};
        collect_moov_padding(moov_orig.data(), moov_box.start, moov_box, moov_box.payload_start(),
                             ancestors, moov_plan, 0);
        moov_plan.finalize();
        for (const auto& [_, len] : moov_plan.removed) mp4_pad_bytes += len;
        strip_top = top_zero_pad;
        // never strip top[0] if doing so would expose an unrecognized leading box type
        if (!top.empty() && strip_top[0]) {
            std::size_t first_kept = 0;
            while (first_kept < top.size() && strip_top[first_kept]) first_kept++;
            const bool valid_lead = first_kept < top.size() &&
                (top[first_kept].is("ftyp") || top[first_kept].is("moov") ||
                 top[first_kept].is("mdat") || top[first_kept].is("wide") ||
                 top[first_kept].is("free"));
            if (!valid_lead) strip_top[0] = 0;
        }
        for (std::size_t i = 0; i < top.size(); ++i) {
            if (strip_top[i]) mp4_pad_bytes += top[i].total_size;
        }
    }

    // repack all eligible aac tracks in parallel
    struct PackedTrack {
        std::vector<std::vector<uint8_t>> samples;
        bool shrunk_any = false;
    };
    std::vector<PackedTrack> packed_tracks(tracks.size());

    Stats st;
    st.format = ContainerFormat::isobmff;
    st.input_bytes = file_size;
    st.mp4_padding_saved_bytes = mp4_pad_bytes;

    for (std::size_t ti = 0; ti < tracks.size(); ++ti) {
        const auto& tr = tracks[ti];
        if (!tr.is_aac || tr.sample_count == 0u) continue;
        st.aac_tracks++;

        // read raw sample bytes for this aac track (ordered by chunk)
        std::vector<std::vector<uint8_t>> orig_samples(tr.sample_count);
        for (const auto& cr : chunks) {
            if (cr.track_idx != ti) continue;
            uint64_t off = cr.orig_offset;
            for (uint32_t k = 0; k < cr.sample_count; ++k) {
                const uint32_t sidx = cr.first_sample + k;
                const uint32_t ssz = tr.sample_sizes[sidx];
                orig_samples[sidx].resize(ssz);
                if (ssz > 0u) {
                    in.seekg(static_cast<std::streamoff>(off));
                    in.read(reinterpret_cast<char*>(orig_samples[sidx].data()),
                            static_cast<std::streamsize>(ssz));
                    if (!in) {
                        msg.report(MessageLevel::error, "cannot read AAC sample from " + input.u8string());
                        return false;
                    }
                }
                off += ssz;
            }
        }

        auto& pt = packed_tracks[ti];
        pt.samples.resize(tr.sample_count);
        constexpr std::size_t kBatch = 256;
        const std::size_t n_batches = (tr.sample_count + kBatch - 1u) / kBatch;
        std::vector<Stats> bstats(n_batches);
        std::vector<uint8_t> bshrunk(n_batches, 0);

        run_parallel(n_batches, cfg, [&](std::size_t b) {
            const std::size_t lo = b * kBatch;
            const std::size_t hi = std::min<std::size_t>(lo + kBatch, tr.sample_count);
            auto& bs = bstats[b];
            for (std::size_t s = lo; s < hi; ++s) {
                bs.frames_total++;
                FrameResult fr = pack_frame(orig_samples[s].data(), orig_samples[s].size(),
                                            tr.sf_idx, cfg);
                if (!fr.parsed) {
                    bs.frames_skipped++;
                    pt.samples[s] = std::move(orig_samples[s]);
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
                if (fr.shrunk) {
                    bs.frames_shrunk++;
                    bshrunk[b] = 1;
                }
                pt.samples[s] = std::move(fr.data);
            }
        });

        for (std::size_t b = 0; b < n_batches; ++b) {
            if (bshrunk[b]) pt.shrunk_any = true;
            const auto& bs = bstats[b];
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
    }

    // update chunk sizes and compute per-mdat new sizes
    std::vector<uint64_t> mdat_saved(mdats.size(), 0);
    for (auto& cr : chunks) {
        if (!tracks[cr.track_idx].is_aac) continue;
        uint64_t nsz = 0;
        const auto& ps = packed_tracks[cr.track_idx].samples;
        for (uint32_t k = 0; k < cr.sample_count; ++k) nsz += ps[cr.first_sample + k].size();
        cr.new_size = nsz;
        mdat_saved[cr.mdat_idx] += (cr.orig_size - nsz);
    }

    uint64_t total_mdat_saved = 0;
    for (uint64_t s : mdat_saved) total_mdat_saved += s;

    if (total_mdat_saved == 0u && mp4_pad_bytes == 0u) {
        st.output_bytes = file_size;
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

    // build new moov buffer with stripped padding and updated container sizes
    std::vector<uint8_t> moov_new;
    moov_new.reserve(moov_orig.size());
    {
        uint64_t cur = 0;
        for (const auto& [rstart, rlen] : moov_plan.removed) {
            if (rstart > cur) {
                moov_new.insert(moov_new.end(),
                                moov_orig.begin() + static_cast<std::ptrdiff_t>(cur),
                                moov_orig.begin() + static_cast<std::ptrdiff_t>(rstart));
            }
            cur = rstart + rlen;
        }
        if (cur < moov_orig.size()) {
            moov_new.insert(moov_new.end(),
                            moov_orig.begin() + static_cast<std::ptrdiff_t>(cur),
                            moov_orig.end());
        }
        for (const auto& [rel, dec] : moov_plan.dec_by_rel) {
            const Box& b = moov_plan.box_by_rel.at(rel);
            if (!b.explicit_size) continue;
            const uint64_t new_pos = moov_plan.shift(rel);
            const uint64_t new_sz = b.total_size - dec;
            if (b.header_size == 16u) write_be64(moov_new.data() + new_pos + 8u, new_sz);
            else write_be32(moov_new.data() + new_pos, static_cast<uint32_t>(new_sz));
        }
    }

    // map top-level box index -> mdat index (-1 if not mdat)
    std::vector<int> top_to_mdat(top.size(), -1);
    for (std::size_t mi = 0; mi < mdat_top_indices.size(); ++mi) {
        top_to_mdat[mdat_top_indices[mi]] = static_cast<int>(mi);
    }

    // compute exact new file offsets for all top-level boxes and all chunks
    std::vector<uint64_t> mdat_new_payload_start(mdats.size(), 0);
    std::vector<uint64_t> mdat_new_total(mdats.size(), 0);
    uint64_t out_cursor = 0;
    for (std::size_t i = 0; i < top.size(); ++i) {
        if (strip_top[i]) continue;
        if (static_cast<int>(i) == moov_idx) {
            out_cursor += moov_new.size();
        } else if (top_to_mdat[i] >= 0) {
            const std::size_t mi = static_cast<std::size_t>(top_to_mdat[i]);
            const uint64_t new_tot = mdats[mi].total_size - mdat_saved[mi];
            mdat_new_total[mi] = new_tot;
            mdat_new_payload_start[mi] = out_cursor + mdats[mi].header_size;
            out_cursor += new_tot;
        } else {
            out_cursor += top[i].total_size;
        }
    }

    // compute each chunk's new offset inside its mdat (preserving original gaps)
    std::vector<std::vector<std::size_t>> mdat_chunks(mdats.size());
    for (std::size_t ci = 0; ci < chunks.size(); ++ci) {
        mdat_chunks[chunks[ci].mdat_idx].push_back(ci);
    }
    for (std::size_t mi = 0; mi < mdats.size(); ++mi) {
        uint64_t in_pos = mdats[mi].payload_start();
        uint64_t out_pos = mdat_new_payload_start[mi];
        for (std::size_t ci : mdat_chunks[mi]) {
            auto& cr = chunks[ci];
            const uint64_t gap = cr.orig_offset - in_pos;
            out_pos += gap;
            cr.new_offset = out_pos;
            out_pos += cr.new_size;
            in_pos = cr.orig_offset + cr.orig_size;
        }
    }

    // patch stsz and stco/co64 inside moov_new
    std::vector<uint64_t> stco_off_by_track(tracks.size(), 0);
    for (std::size_t ti = 0; ti < tracks.size(); ++ti) {
        const auto& tr = tracks[ti];
        if (!tr.chunk_offsets.empty()) {
            stco_off_by_track[ti] = moov_plan.shift(tr.stco_entries_rel);
        }
        if (tr.is_aac && packed_tracks[ti].shrunk_any) {
            const uint64_t stsz_off = moov_plan.shift(tr.stsz_entries_rel);
            for (uint32_t s = 0; s < tr.sample_count; ++s) {
                write_be32(moov_new.data() + stsz_off + static_cast<std::size_t>(s) * 4u,
                           static_cast<uint32_t>(packed_tracks[ti].samples[s].size()));
            }
        }
    }
    for (const auto& cr : chunks) {
        const auto& tr = tracks[cr.track_idx];
        const uint64_t stco_off = stco_off_by_track[cr.track_idx];
        if (tr.co64) {
            write_be64(moov_new.data() + stco_off + cr.chunk_idx * 8u, cr.new_offset);
        } else {
            if (cr.new_offset > std::numeric_limits<uint32_t>::max()) {
                msg.report(MessageLevel::error, "stco offset exceeds 32 bits");
                return false;
            }
            write_be32(moov_new.data() + stco_off + cr.chunk_idx * 4u,
                       static_cast<uint32_t>(cr.new_offset));
        }
    }

    if (out_cursor >= file_size) {
        st.output_bytes = file_size;
        std::error_code eq_ec;
        const bool same = (input == output) || std::filesystem::equivalent(input, output, eq_ec);
        if (!same) {
            std::error_code ec;
            std::filesystem::copy_file(input, output, std::filesystem::copy_options::overwrite_existing, ec);
            if (ec) return false;
        }
        if (out_stats) *out_stats = st;
        return true;
    }

    // stream-write output to an exclusively created temporary file then atomically rename
    TempFile tf;
    if (!tf.create(output, err)) {
        msg.report(MessageLevel::error, err + ": " + output.u8string());
        return false;
    }
    std::vector<char> sbuf(kStreamBufBytes);
    static constexpr uint8_t kMdatTag[4] = {'m', 'd', 'a', 't'};
    for (std::size_t i = 0; i < top.size(); ++i) {
        if (strip_top[i]) continue;
        if (static_cast<int>(i) == moov_idx) {
            if (!tf.write(moov_new.data(), moov_new.size())) {
                msg.report(MessageLevel::error, "failed writing ISOBMFF output: " + output.u8string());
                return false;
            }
        } else if (top_to_mdat[i] >= 0) {
            const std::size_t mi = static_cast<std::size_t>(top_to_mdat[i]);
            const Box& mb = mdats[mi];
            uint8_t hdr[16]{};
            if (mb.header_size == 16u) {
                write_be32(hdr, 1u);
                std::memcpy(hdr + 4, kMdatTag, 4);
                write_be64(hdr + 8, mdat_new_total[mi]);
            } else {
                write_be32(hdr, mb.explicit_size ? static_cast<uint32_t>(mdat_new_total[mi]) : 0u);
                std::memcpy(hdr + 4, kMdatTag, 4);
            }
            if (!tf.write(hdr, static_cast<std::size_t>(mb.header_size))) {
                msg.report(MessageLevel::error, "failed writing ISOBMFF output: " + output.u8string());
                return false;
            }

            uint64_t in_pos = mb.payload_start();
            for (std::size_t ci : mdat_chunks[mi]) {
                const auto& cr = chunks[ci];
                if (cr.orig_offset > in_pos) {
                    if (!stream_copy_range(in, tf, in_pos, cr.orig_offset - in_pos, sbuf)) {
                        msg.report(MessageLevel::error, "failed writing ISOBMFF output: " + output.u8string());
                        return false;
                    }
                }
                if (tracks[cr.track_idx].is_aac) {
                    const auto& ps = packed_tracks[cr.track_idx].samples;
                    for (uint32_t k = 0; k < cr.sample_count; ++k) {
                        const auto& samp = ps[cr.first_sample + k];
                        if (!samp.empty() && !tf.write(samp.data(), samp.size())) {
                            msg.report(MessageLevel::error, "failed writing ISOBMFF output: " + output.u8string());
                            return false;
                        }
                    }
                } else {
                    if (!stream_copy_range(in, tf, cr.orig_offset, cr.orig_size, sbuf)) {
                        msg.report(MessageLevel::error, "failed writing ISOBMFF output: " + output.u8string());
                        return false;
                    }
                }
                in_pos = cr.orig_offset + cr.orig_size;
            }
            if (mb.end() > in_pos) {
                if (!stream_copy_range(in, tf, in_pos, mb.end() - in_pos, sbuf)) {
                    msg.report(MessageLevel::error, "failed writing ISOBMFF output: " + output.u8string());
                    return false;
                }
            }
        } else {
            if (!stream_copy_range(in, tf, top[i].start, top[i].total_size, sbuf)) {
                msg.report(MessageLevel::error, "failed writing ISOBMFF output: " + output.u8string());
                return false;
            }
        }
    }

    // close input before atomic rename (required on windows for in-place)
    in.close();
    if (!tf.commit(err)) {
        msg.report(MessageLevel::error, err + ": " + output.u8string());
        return false;
    }

    st.output_bytes = out_cursor;
    if (out_stats) *out_stats = st;
    return true;
}

bool verify_isobmff_equal(const std::filesystem::path& a,
                          const std::filesystem::path& b,
                          const Config& cfg,
                          Messages& msg) {
    struct ParsedIso {
        std::ifstream in;
        uint64_t file_size = 0;
        std::vector<Box> top;
        std::vector<uint8_t> top_zero_pad;
        Box moov_box;
        std::vector<uint8_t> moov_buf;
        std::vector<Box> mdats;
        std::vector<TrackInfo> tracks;
        std::vector<ChunkRef> chunks;
        bool has_unsafe_offsets = false;
        bool has_c2pa = false;
    };

    auto load = [&](const std::filesystem::path& p, ParsedIso& out) -> bool {
        out.in.open(p, std::ios::binary | std::ios::ate);
        if (!out.in) return false;
        const std::streampos ep = out.in.tellg();
        if (ep <= 0) return false;
        out.file_size = static_cast<uint64_t>(ep);
        out.in.seekg(0);

        std::string err;
        if (!parse_boxes_stream(out.in, 0, out.file_size, out.top, err)) return false;
        out.top_zero_pad.assign(out.top.size(), 0);
        int moov_idx = -1;
        for (std::size_t i = 0; i < out.top.size(); ++i) {
            if (out.top[i].is("moof")) return false;
            if (out.top[i].is("mfra") || out.top[i].is("sidx") || out.top[i].is("ssix")) {
                out.has_unsafe_offsets = true;
            } else if (out.top[i].is("moov")) {
                if (moov_idx >= 0) return false;
                moov_idx = static_cast<int>(i);
            } else if (out.top[i].is("mdat")) {
                out.mdats.push_back(out.top[i]);
            } else if (out.top[i].is("c2pa") || out.top[i].is("jumb") || is_c2pa_uuid_stream(out.in, out.top[i])) {
                out.has_c2pa = true;
            } else if (is_padding_box(out.top[i])) {
                out.top_zero_pad[i] = is_zero_padding_stream(out.in, out.top[i]) ? 1u : 0u;
            }
        }
        if (moov_idx < 0 || out.top[static_cast<std::size_t>(moov_idx)].total_size > kMaxMoovBytes) return false;
        out.moov_box = out.top[static_cast<std::size_t>(moov_idx)];
        out.moov_buf.resize(static_cast<std::size_t>(out.moov_box.total_size));
        out.in.clear();
        out.in.seekg(static_cast<std::streamoff>(out.moov_box.start));
        out.in.read(reinterpret_cast<char*>(out.moov_buf.data()),
                    static_cast<std::streamsize>(out.moov_buf.size()));
        if (!out.in) return false;
        std::vector<Box> mc;
        if (!parse_boxes_mem(out.moov_buf.data(), out.moov_box.start,
                             out.moov_box.payload_start(), out.moov_box.end(), mc)) {
            return false;
        }
        for (const auto& c : mc) {
            if (c.is("cmov") || c.is("mvex") || c.is("rmra")) {
                out.has_unsafe_offsets = true;
                continue;
            }
            if (c.is("c2pa") || c.is("jumb")) {
                out.has_c2pa = true;
                continue;
            }
            if (!c.is("trak")) continue;
            TrackInfo tr;
            if (!parse_track(out.moov_buf.data(), out.moov_box.start, c, tr, err)) return false;
            if (tr.has_dup_stco || tr.has_saio) out.has_unsafe_offsets = true;
            if (tr.is_aac && (tr.const_sample_size > 0u || tr.has_stz2)) tr.is_aac = false;
            out.tracks.push_back(std::move(tr));
        }

        std::vector<uint64_t> known_stco;
        known_stco.reserve(out.tracks.size());
        for (const auto& tr : out.tracks) {
            if (tr.stco_type_pos != 0u) known_stco.push_back(tr.stco_type_pos);
        }
        std::sort(known_stco.begin(), known_stco.end());
        auto record_unsafe = [&](UnsafeKind k) {
            if (k == UnsafeKind::c2pa) out.has_c2pa = true;
            else if (k != UnsafeKind::none) out.has_unsafe_offsets = true;
        };
        record_unsafe(scan_unknown_offsets_mem(
            out.moov_buf.data(), out.moov_buf.size(), out.moov_box.start, out.moov_box.end(),
            out.file_size, known_stco));
        for (std::size_t i = 0; i < out.top.size(); ++i) {
            if (static_cast<int>(i) == moov_idx || out.top[i].is("mdat") || out.top_zero_pad[i]) continue;
            bool read_ok = true;
            record_unsafe(scan_unknown_offsets_stream(out.in, out.top[i], out.file_size, read_ok));
            if (!read_ok) return false;
        }
        return build_track_chunks(out.tracks, out.mdats, out.file_size, out.chunks, err);
    };

    auto normalize_moov = [](const ParsedIso& pi, std::vector<uint8_t>& norm) -> bool {
        MoovStripPlan plan;
        std::vector<Box> ancestors = {pi.moov_box};
        collect_moov_padding(pi.moov_buf.data(), pi.moov_box.start, pi.moov_box,
                             pi.moov_box.payload_start(), ancestors, plan, 0);
        plan.finalize();
        norm.clear();
        norm.reserve(pi.moov_buf.size());
        uint64_t cur = 0;
        for (const auto& [rstart, rlen] : plan.removed) {
            if (rstart > cur) {
                norm.insert(norm.end(),
                            pi.moov_buf.begin() + static_cast<std::ptrdiff_t>(cur),
                            pi.moov_buf.begin() + static_cast<std::ptrdiff_t>(rstart));
            }
            cur = rstart + rlen;
        }
        if (cur < pi.moov_buf.size()) {
            norm.insert(norm.end(),
                        pi.moov_buf.begin() + static_cast<std::ptrdiff_t>(cur),
                        pi.moov_buf.end());
        }
        for (const auto& [rel, dec] : plan.dec_by_rel) {
            const Box& bx = plan.box_by_rel.at(rel);
            if (!bx.explicit_size) continue;
            const uint64_t new_pos = plan.shift(rel);
            const uint64_t new_sz = bx.total_size - dec;
            if (bx.header_size == 16u) {
                if (new_pos + 16u > norm.size()) return false;
                write_be64(norm.data() + new_pos + 8u, new_sz);
            } else {
                if (new_pos + 4u > norm.size()) return false;
                write_be32(norm.data() + new_pos, static_cast<uint32_t>(new_sz));
            }
        }
        // mask stsz (aac tracks only) and stco/co64 entries; everything else must match byte-for-byte
        for (const auto& tr : pi.tracks) {
            if (tr.is_aac && tr.const_sample_size == 0u && tr.sample_count > 0u) {
                const uint64_t off = plan.shift(tr.stsz_entries_rel);
                const uint64_t len = static_cast<uint64_t>(tr.sample_count) * 4u;
                if (off + len > norm.size()) return false;
                std::memset(norm.data() + off, 0, static_cast<std::size_t>(len));
            }
            if (!tr.chunk_offsets.empty()) {
                const uint64_t off = plan.shift(tr.stco_entries_rel);
                const uint64_t len = static_cast<uint64_t>(tr.chunk_offsets.size()) * (tr.co64 ? 8u : 4u);
                if (off + len > norm.size()) return false;
                std::memset(norm.data() + off, 0, static_cast<std::size_t>(len));
            }
        }
        return true;
    };

    ParsedIso pa, pb;
    if (!load(a, pa) || !load(b, pb)) {
        msg.report(MessageLevel::error, "verify_equal: failed to parse ISOBMFF files");
        return false;
    }

    std::vector<char> ba(kStreamBufBytes), bb(kStreamBufBytes);
    // byte-identical valid isobmff files are always equal (including unchanged iloc/hint files)
    if (pa.file_size == pb.file_size &&
        stream_compare_range(pa.in, 0, pb.in, 0, pa.file_size, ba, bb)) {
        return true;
    }

    // if files differ, untracked offsets or c2pa signatures cannot be verified as preserved
    if (pa.has_unsafe_offsets || pb.has_unsafe_offsets || pa.has_c2pa || pb.has_c2pa) return false;

    if (pa.tracks.size() != pb.tracks.size() || pa.mdats.size() != pb.mdats.size()) return false;

    // compare all non-zero-padding top-level boxes (except moov/mdat checked in detail below)
    std::vector<std::size_t> top_a, top_b;
    for (std::size_t i = 0; i < pa.top.size(); ++i) if (!pa.top_zero_pad[i]) top_a.push_back(i);
    for (std::size_t i = 0; i < pb.top.size(); ++i) if (!pb.top_zero_pad[i]) top_b.push_back(i);
    if (top_a.size() != top_b.size()) return false;
    for (std::size_t i = 0; i < top_a.size(); ++i) {
        const Box& bxa = pa.top[top_a[i]];
        const Box& bxb = pb.top[top_b[i]];
        if (std::memcmp(bxa.fourcc, bxb.fourcc, 4) != 0) return false;
        if (bxa.is("moov") || bxa.is("mdat")) continue;
        if (bxa.payload_size() != bxb.payload_size()) return false;
        if (!stream_compare_range(pa.in, bxa.payload_start(),
                                  pb.in, bxb.payload_start(),
                                  bxa.payload_size(), ba, bb)) {
            return false;
        }
    }

    // compare normalized moov byte-for-byte (catches any metadata, cover art, edit list, or header change)
    std::vector<uint8_t> norm_a, norm_b;
    if (!normalize_moov(pa, norm_a) || !normalize_moov(pb, norm_b) || norm_a != norm_b) {
        return false;
    }

    // hint tracks reference audio samples by byte offset/length, so any sample size change breaks them
    bool has_hint = false;
    for (const auto& tr : pa.tracks) if (tr.is_hint) has_hint = true;
    for (const auto& tr : pb.tracks) if (tr.is_hint) has_hint = true;

    // compare unreferenced gap bytes inside every mdat (before, between, and after chunks)
    std::vector<std::vector<std::size_t>> mdat_chunks_a(pa.mdats.size());
    std::vector<std::vector<std::size_t>> mdat_chunks_b(pb.mdats.size());
    for (std::size_t i = 0; i < pa.chunks.size(); ++i) mdat_chunks_a[pa.chunks[i].mdat_idx].push_back(i);
    for (std::size_t i = 0; i < pb.chunks.size(); ++i) mdat_chunks_b[pb.chunks[i].mdat_idx].push_back(i);
    for (std::size_t mi = 0; mi < pa.mdats.size(); ++mi) {
        const auto& mca = mdat_chunks_a[mi];
        const auto& mcb = mdat_chunks_b[mi];
        if (mca.size() != mcb.size()) return false;
        uint64_t pos_a = pa.mdats[mi].payload_start();
        uint64_t pos_b = pb.mdats[mi].payload_start();
        for (std::size_t k = 0; k < mca.size(); ++k) {
            const auto& ca = pa.chunks[mca[k]];
            const auto& cb = pb.chunks[mcb[k]];
            if (ca.track_idx != cb.track_idx || ca.chunk_idx != cb.chunk_idx) return false;
            const uint64_t gap_a = ca.orig_offset - pos_a;
            const uint64_t gap_b = cb.orig_offset - pos_b;
            if (gap_a != gap_b) return false;
            if (gap_a > 0u && !stream_compare_range(pa.in, pos_a, pb.in, pos_b, gap_a, ba, bb)) {
                return false;
            }
            pos_a = ca.orig_offset + ca.orig_size;
            pos_b = cb.orig_offset + cb.orig_size;
        }
        const uint64_t tail_a = pa.mdats[mi].end() - pos_a;
        const uint64_t tail_b = pb.mdats[mi].end() - pos_b;
        if (tail_a != tail_b) return false;
        if (tail_a > 0u && !stream_compare_range(pa.in, pos_a, pb.in, pos_b, tail_a, ba, bb)) {
            return false;
        }
    }

    for (std::size_t ti = 0; ti < pa.tracks.size(); ++ti) {
        const auto& ta = pa.tracks[ti];
        const auto& tb = pb.tracks[ti];
        if (ta.is_aac != tb.is_aac || ta.sf_idx != tb.sf_idx ||
            ta.co64 != tb.co64 || ta.sample_count != tb.sample_count ||
            ta.chunk_offsets.size() != tb.chunk_offsets.size()) {
            return false;
        }
        if (has_hint && ta.sample_sizes != tb.sample_sizes) return false;

        // gather chunks for track ti ordered by chunk_idx
        std::vector<const ChunkRef*> ca(ta.chunk_offsets.size(), nullptr);
        std::vector<const ChunkRef*> cb(tb.chunk_offsets.size(), nullptr);
        for (const auto& c : pa.chunks) if (c.track_idx == ti) ca[c.chunk_idx] = &c;
        for (const auto& c : pb.chunks) if (c.track_idx == ti) cb[c.chunk_idx] = &c;

        if (!ta.is_aac) {
            for (std::size_t ci = 0; ci < ca.size(); ++ci) {
                if (!ca[ci] || !cb[ci] || ca[ci]->sample_count != cb[ci]->sample_count) return false;
                if (ca[ci]->orig_size != cb[ci]->orig_size) return false;
                if (!stream_compare_range(pa.in, ca[ci]->orig_offset, pb.in, cb[ci]->orig_offset,
                                          ca[ci]->orig_size, ba, bb)) {
                    return false;
                }
            }
            continue;
        }

        constexpr std::size_t kWindowSamples = 8192;
        constexpr std::size_t kMaxSlabBytes = 8u * 1024u * 1024u;
        constexpr std::size_t kSubBatch = 128;
        struct SampleSpan {
            std::size_t off_a = 0;
            uint32_t len_a = 0;
            std::size_t off_b = 0;
            uint32_t len_b = 0;
        };
        std::vector<SampleSpan> batch;
        std::vector<uint8_t> slab_a;
        std::vector<uint8_t> slab_b;
        batch.reserve(kWindowSamples);

        auto flush_batch = [&]() -> bool {
            if (batch.empty()) return true;
            const std::size_t n_sub = (batch.size() + kSubBatch - 1u) / kSubBatch;
            std::atomic<bool> ok{true};
            run_parallel(n_sub, cfg, [&](std::size_t b_idx) {
                if (!ok.load(std::memory_order_relaxed)) return;
                const std::size_t lo = b_idx * kSubBatch;
                const std::size_t hi = std::min(lo + kSubBatch, batch.size());
                for (std::size_t i = lo; i < hi; ++i) {
                    if (!ok.load(std::memory_order_relaxed)) return;
                    const auto& sp = batch[i];
                    if (!verify_frame_equal(slab_a.data() + sp.off_a, sp.len_a,
                                            slab_b.data() + sp.off_b, sp.len_b, ta.sf_idx)) {
                        ok.store(false, std::memory_order_relaxed);
                        return;
                    }
                }
            });
            batch.clear();
            slab_a.clear();
            slab_b.clear();
            return ok.load(std::memory_order_relaxed);
        };

        for (std::size_t ci = 0; ci < ca.size(); ++ci) {
            if (!ca[ci] || !cb[ci] || ca[ci]->sample_count != cb[ci]->sample_count) return false;
            uint64_t oa = ca[ci]->orig_offset;
            uint64_t ob = cb[ci]->orig_offset;
            uint32_t k = 0;
            while (k < ca[ci]->sample_count) {
                const uint32_t k_start = k;
                uint64_t bytes_a = 0;
                uint64_t bytes_b = 0;
                while (k < ca[ci]->sample_count) {
                    const uint32_t sidx = ca[ci]->first_sample + k;
                    const uint32_t sza = ta.sample_sizes[sidx];
                    const uint32_t szb = tb.sample_sizes[sidx];
                    if (!batch.empty() &&
                        (batch.size() + static_cast<std::size_t>(k - k_start) >= kWindowSamples ||
                         slab_a.size() + bytes_a + sza > kMaxSlabBytes ||
                         slab_b.size() + bytes_b + szb > kMaxSlabBytes)) {
                        break;
                    }
                    if (k > k_start &&
                        (static_cast<std::size_t>(k - k_start) >= kWindowSamples ||
                         bytes_a + sza > kMaxSlabBytes ||
                         bytes_b + szb > kMaxSlabBytes)) {
                        break;
                    }
                    bytes_a += sza;
                    bytes_b += szb;
                    ++k;
                }
                if (k == k_start) {
                    if (!flush_batch()) return false;
                    continue;
                }

                const std::size_t base_a = slab_a.size();
                const std::size_t base_b = slab_b.size();
                if (bytes_a > 0u) {
                    slab_a.resize(base_a + static_cast<std::size_t>(bytes_a));
                    pa.in.clear();
                    pa.in.seekg(static_cast<std::streamoff>(oa));
                    pa.in.read(reinterpret_cast<char*>(slab_a.data() + base_a),
                               static_cast<std::streamsize>(bytes_a));
                    if (!pa.in) return false;
                }
                if (bytes_b > 0u) {
                    slab_b.resize(base_b + static_cast<std::size_t>(bytes_b));
                    pb.in.clear();
                    pb.in.seekg(static_cast<std::streamoff>(ob));
                    pb.in.read(reinterpret_cast<char*>(slab_b.data() + base_b),
                               static_cast<std::streamsize>(bytes_b));
                    if (!pb.in) return false;
                }
                std::size_t cur_a = base_a;
                std::size_t cur_b = base_b;
                for (uint32_t j = k_start; j < k; ++j) {
                    const uint32_t sidx = ca[ci]->first_sample + j;
                    const uint32_t sza = ta.sample_sizes[sidx];
                    const uint32_t szb = tb.sample_sizes[sidx];
                    batch.push_back({cur_a, sza, cur_b, szb});
                    cur_a += sza;
                    cur_b += szb;
                }
                oa += bytes_a;
                ob += bytes_b;

                if (batch.size() >= kWindowSamples ||
                    slab_a.size() >= kMaxSlabBytes ||
                    slab_b.size() >= kMaxSlabBytes) {
                    if (!flush_batch()) return false;
                }
            }
        }
        if (!flush_batch()) return false;
    }
    return true;
}

} // namespace aacpacker::detail
