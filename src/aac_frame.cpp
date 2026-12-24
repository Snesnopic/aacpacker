#include "aac_frame.hpp"
#include "bitstream.hpp"
#include "tables.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <utility>
#include <vector>

namespace aacpacker {

namespace {

using namespace detail;
using namespace tables;

constexpr int kInf = static_cast<int>(1u << 28u);
constexpr std::size_t kMaxElementsPerFrame = 64;

struct BitSlice {
    std::size_t start = 0;
    std::size_t len = 0;
};

struct Section {
    uint8_t cb = 0;
    uint8_t len = 0;
};

struct TnsFilter {
    int length = 0;
    int order = 0;
    int direction = 0;
    int compress = 0;
    int raw_coef[20]{};
};

struct TnsData {
    int n_filt[8]{};
    int coef_res[8]{};
    TnsFilter filt[8][4]{};
};

struct IcsInfo {
    uint8_t reserved_bit = 0;
    uint8_t window_sequence = 0;
    uint8_t window_shape = 0;
    uint8_t max_sfb = 0;
    uint8_t scale_factor_grouping = 0;
    uint8_t predictor_present = 0;

    int num_windows = 1;
    int num_window_groups = 1;
    int group_len[8] = {1, 0, 0, 0, 0, 0, 0, 0};
    int num_swb = 0;
    const uint16_t* swb_offset = nullptr;

    [[nodiscard]] bool equal_for_common(const IcsInfo& o) const {
        return reserved_bit == o.reserved_bit &&
               window_sequence == o.window_sequence &&
               window_shape == o.window_shape &&
               max_sfb == o.max_sfb &&
               scale_factor_grouping == o.scale_factor_grouping &&
               predictor_present == o.predictor_present;
    }
};

struct Ics {
    uint8_t global_gain = 0;
    IcsInfo info;

    std::vector<Section> sections[8];
    uint8_t band_type[8][64]{};

    int sf_abs[8][64]{};
    int is_abs[8][64]{};
    bool has_noise = false;
    int first_noise_9bit = 0;
    std::vector<int> noise_deltas;

    bool pulse_present = false;
    BitSlice pulse_bits;
    int num_pulse = 0;
    int pulse_pos[4]{};
    int pulse_amp[4]{};

    bool tns_present = false;
    TnsData tns;
    bool gain_control_present = false;

    int16_t coeffs[1024]{};
};

struct Element {
    enum Kind : uint8_t { SCE, CPE, LFE, DSE, FIL } kind = SCE;
    uint8_t tag = 0;

    bool common_window = false;
    uint8_t ms_mask_present = 0;
    uint8_t ms_mask[8][64]{};
    Ics ch[2];

    bool dse_byte_align = false;
    bool dse_had_escape = false;
    std::vector<uint8_t> dse_bytes;

    std::vector<uint8_t> fil_bytes;
    bool fil_had_escape = false;
    bool fil_is_pure_padding = false;
};

int ilog2_positive(int v) {
    unsigned u = static_cast<unsigned>(v);
    int b = 0;
    while (u > 1u) {
        u >>= 1u;
        ++b;
    }
    return b;
}

bool parse_ics_info(BitReader& br, IcsInfo& info, int sf_idx) {
    if (sf_idx < 0 || sf_idx > 12) return false;
    info.reserved_bit = static_cast<uint8_t>(br.read1());
    info.window_sequence = static_cast<uint8_t>(br.read(2));
    info.window_shape = static_cast<uint8_t>(br.read1());
    if (info.window_sequence == 2) {
        info.max_sfb = static_cast<uint8_t>(br.read(4));
        info.scale_factor_grouping = static_cast<uint8_t>(br.read(7));
        info.predictor_present = 0;
        info.num_windows = 8;
        info.num_swb = static_cast<int>(ff_aac_num_swb_128[sf_idx]);
        info.swb_offset = ff_swb_offset_128[sf_idx];
        info.num_window_groups = 1;
        info.group_len[0] = 1;
        for (int i = 0; i < 7; ++i) {
            if (info.scale_factor_grouping & (1u << static_cast<unsigned>(6 - i))) {
                info.group_len[info.num_window_groups - 1]++;
            } else {
                info.group_len[info.num_window_groups++] = 1;
            }
        }
    } else {
        info.max_sfb = static_cast<uint8_t>(br.read(6));
        info.scale_factor_grouping = 0;
        info.predictor_present = static_cast<uint8_t>(br.read1());
        if (info.predictor_present != 0) return false;
        info.num_windows = 1;
        info.num_window_groups = 1;
        info.group_len[0] = 1;
        info.num_swb = static_cast<int>(ff_aac_num_swb_1024[sf_idx]);
        info.swb_offset = ff_swb_offset_1024[sf_idx];
    }
    if (info.max_sfb > info.num_swb) return false;
    return !br.error;
}

void write_ics_info(BitWriter& bw, const IcsInfo& info) {
    bw.write1(info.reserved_bit);
    bw.write(info.window_sequence, 2);
    bw.write1(info.window_shape);
    if (info.window_sequence == 2) {
        bw.write(info.max_sfb, 4);
        bw.write(info.scale_factor_grouping, 7);
    } else {
        bw.write(info.max_sfb, 6);
        bw.write1(info.predictor_present);
    }
}

int read_escape(BitReader& br) {
    int n = 4;
    while (br.read1() == 1u) {
        ++n;
        if (n > 13 || br.error) return -1;
    }
    const int val = static_cast<int>(1u << static_cast<unsigned>(n)) + static_cast<int>(br.read(n));
    if (br.error || val > 8191) return -1;
    return val;
}

void write_escape(BitWriter& bw, int abs_v) {
    const int n = ilog2_positive(abs_v);
    for (int i = 0; i < n - 4; ++i) bw.write1(1);
    bw.write1(0);
    bw.write(static_cast<uint32_t>(abs_v) - (1u << static_cast<unsigned>(n)), n);
}

int band_spectral_bits(const int16_t* coeffs, int width, uint8_t cb) {
    const uint8_t* bl = ff_aac_spectral_bits[cb - 1];
    int bits = 0;
    if (cb <= 2) {
        for (int i = 0; i < width; i += 4) {
            const int idx = (coeffs[i] + 1) * 27 + (coeffs[i + 1] + 1) * 9 +
                            (coeffs[i + 2] + 1) * 3 + (coeffs[i + 3] + 1);
            bits += static_cast<int>(bl[idx]);
        }
    } else if (cb <= 4) {
        for (int i = 0; i < width; i += 4) {
            const int a0 = std::abs(coeffs[i]);
            const int a1 = std::abs(coeffs[i + 1]);
            const int a2 = std::abs(coeffs[i + 2]);
            const int a3 = std::abs(coeffs[i + 3]);
            bits += static_cast<int>(bl[a0 * 27 + a1 * 9 + a2 * 3 + a3]);
            bits += (a0 != 0) + (a1 != 0) + (a2 != 0) + (a3 != 0);
        }
    } else if (cb <= 6) {
        for (int i = 0; i < width; i += 2) {
            bits += static_cast<int>(bl[(coeffs[i] + 4) * 9 + (coeffs[i + 1] + 4)]);
        }
    } else if (cb <= 8) {
        for (int i = 0; i < width; i += 2) {
            const int a0 = std::abs(coeffs[i]);
            const int a1 = std::abs(coeffs[i + 1]);
            bits += static_cast<int>(bl[a0 * 8 + a1]) + (a0 != 0) + (a1 != 0);
        }
    } else if (cb <= 10) {
        for (int i = 0; i < width; i += 2) {
            const int a0 = std::abs(coeffs[i]);
            const int a1 = std::abs(coeffs[i + 1]);
            bits += static_cast<int>(bl[a0 * 13 + a1]) + (a0 != 0) + (a1 != 0);
        }
    } else if (cb == 11) {
        for (int i = 0; i < width; i += 2) {
            const int a0 = std::abs(coeffs[i]);
            const int a1 = std::abs(coeffs[i + 1]);
            const int e0 = std::min(a0, 16);
            const int e1 = std::min(a1, 16);
            bits += static_cast<int>(bl[e0 * 17 + e1]) + (a0 != 0) + (a1 != 0);
            if (a0 >= 16) bits += 2 * ilog2_positive(a0) - 3;
            if (a1 >= 16) bits += 2 * ilog2_positive(a1) - 3;
        }
    }
    return bits;
}

void write_band_spectral(BitWriter& bw, const int16_t* coeffs, int width, uint8_t cb) {
    const uint16_t* sc = ff_aac_spectral_codes[cb - 1];
    const uint8_t* bl = ff_aac_spectral_bits[cb - 1];
    if (cb <= 2) {
        for (int i = 0; i < width; i += 4) {
            const int idx = (coeffs[i] + 1) * 27 + (coeffs[i + 1] + 1) * 9 +
                            (coeffs[i + 2] + 1) * 3 + (coeffs[i + 3] + 1);
            bw.write(sc[idx], static_cast<int>(bl[idx]));
        }
    } else if (cb <= 4) {
        for (int i = 0; i < width; i += 4) {
            const int v[4] = {coeffs[i], coeffs[i + 1], coeffs[i + 2], coeffs[i + 3]};
            const int idx = std::abs(v[0]) * 27 + std::abs(v[1]) * 9 +
                            std::abs(v[2]) * 3 + std::abs(v[3]);
            bw.write(sc[idx], static_cast<int>(bl[idx]));
            for (int j = 0; j < 4; ++j) {
                if (v[j] != 0) bw.write1(v[j] < 0 ? 1u : 0u);
            }
        }
    } else if (cb <= 6) {
        for (int i = 0; i < width; i += 2) {
            const int idx = (coeffs[i] + 4) * 9 + (coeffs[i + 1] + 4);
            bw.write(sc[idx], static_cast<int>(bl[idx]));
        }
    } else if (cb <= 8) {
        for (int i = 0; i < width; i += 2) {
            const int v0 = coeffs[i], v1 = coeffs[i + 1];
            const int idx = std::abs(v0) * 8 + std::abs(v1);
            bw.write(sc[idx], static_cast<int>(bl[idx]));
            if (v0 != 0) bw.write1(v0 < 0 ? 1u : 0u);
            if (v1 != 0) bw.write1(v1 < 0 ? 1u : 0u);
        }
    } else if (cb <= 10) {
        for (int i = 0; i < width; i += 2) {
            const int v0 = coeffs[i], v1 = coeffs[i + 1];
            const int idx = std::abs(v0) * 13 + std::abs(v1);
            bw.write(sc[idx], static_cast<int>(bl[idx]));
            if (v0 != 0) bw.write1(v0 < 0 ? 1u : 0u);
            if (v1 != 0) bw.write1(v1 < 0 ? 1u : 0u);
        }
    } else if (cb == 11) {
        for (int i = 0; i < width; i += 2) {
            const int v0 = coeffs[i], v1 = coeffs[i + 1];
            const int a0 = std::abs(v0), a1 = std::abs(v1);
            const int e0 = std::min(a0, 16), e1 = std::min(a1, 16);
            const int idx = e0 * 17 + e1;
            bw.write(sc[idx], static_cast<int>(bl[idx]));
            if (v0 != 0) bw.write1(v0 < 0 ? 1u : 0u);
            if (v1 != 0) bw.write1(v1 < 0 ? 1u : 0u);
            if (a0 >= 16) write_escape(bw, a0);
            if (a1 >= 16) write_escape(bw, a1);
        }
    }
}

bool parse_ics(BitReader& br, Ics& ics, bool common_window, int sf_idx) {
    ics.global_gain = static_cast<uint8_t>(br.read(8));
    if (!common_window && !parse_ics_info(br, ics.info, sf_idx)) return false;

    const auto& info = ics.info;
    const int sect_bits = (info.window_sequence == 2) ? 3 : 5;
    const int sect_esc = static_cast<int>((1u << static_cast<unsigned>(sect_bits)) - 1u);

    // 1. section_data
    for (int g = 0; g < info.num_window_groups; ++g) {
        ics.sections[g].clear();
        int k = 0;
        while (k < info.max_sfb) {
            const uint8_t cb = static_cast<uint8_t>(br.read(4));
            if (cb == 12 || br.error) return false;
            int len = 0;
            while (true) {
                const int incr = static_cast<int>(br.read(sect_bits));
                if (br.error) return false;
                len += incr;
                if (len > info.max_sfb) return false;
                if (incr < sect_esc) break;
            }
            if (len <= 0 || k + len > info.max_sfb) return false;
            ics.sections[g].push_back({cb, static_cast<uint8_t>(len)});
            for (int i = 0; i < len; ++i) ics.band_type[g][k + i] = cb;
            k += len;
        }
    }

    // 2. scale_factor_data
    int sf_cur = static_cast<int>(ics.global_gain);
    int is_cur = 0;
    ics.has_noise = false;
    ics.noise_deltas.clear();
    bool noise_first = true;
    const auto& t = huff_tables();

    for (int g = 0; g < info.num_window_groups; ++g) {
        for (int sfb = 0; sfb < info.max_sfb; ++sfb) {
            const uint8_t cb = ics.band_type[g][sfb];
            if (cb == 0) {
                ics.sf_abs[g][sfb] = sf_cur;
            } else if (cb == 14 || cb == 15) {
                const int sym = br.decode_huff(t.sf_trie);
                if (sym < 0) return false;
                is_cur += sym - 60;
                if (is_cur < -512 || is_cur > 512) return false;
                ics.is_abs[g][sfb] = is_cur;
            } else if (cb == 13) {
                ics.has_noise = true;
                if (noise_first) {
                    noise_first = false;
                    ics.first_noise_9bit = static_cast<int>(br.read(9));
                    if (br.error) return false;
                } else {
                    const int sym = br.decode_huff(t.sf_trie);
                    if (sym < 0) return false;
                    ics.noise_deltas.push_back(sym);
                }
            } else {
                const int sym = br.decode_huff(t.sf_trie);
                if (sym < 0) return false;
                sf_cur += sym - 60;
                if (sf_cur < 0 || sf_cur > 255) return false;
                ics.sf_abs[g][sfb] = sf_cur;
            }
        }
    }

    // 3. pulse_data
    ics.pulse_present = br.read1() != 0;
    ics.num_pulse = 0;
    if (ics.pulse_present) {
        if (info.window_sequence == 2) return false;
        const std::size_t s = br.pos;
        const int num_pulse = static_cast<int>(br.read(2)) + 1;
        const int pulse_swb = static_cast<int>(br.read(6));
        if (br.error || pulse_swb >= info.num_swb) return false;
        int p = static_cast<int>(info.swb_offset[pulse_swb]);
        ics.num_pulse = num_pulse;
        for (int i = 0; i < num_pulse; ++i) {
            p += static_cast<int>(br.read(5));
            const int amp = static_cast<int>(br.read(4));
            if (br.error || p >= static_cast<int>(info.swb_offset[info.num_swb])) return false;
            ics.pulse_pos[i] = p;
            ics.pulse_amp[i] = amp;
        }
        ics.pulse_bits = {s, br.pos - s};
    }

    // 4. tns_data
    ics.tns_present = br.read1() != 0;
    ics.tns = TnsData{};
    if (ics.tns_present) {
        const int is8 = (info.window_sequence == 2) ? 1 : 0;
        const int max_order = is8 ? 7 : 12;
        for (int w = 0; w < info.num_windows; ++w) {
            const int n_filt = static_cast<int>(br.read(2 - is8));
            if (br.error || n_filt > 3) return false;
            ics.tns.n_filt[w] = n_filt;
            if (n_filt > 0) {
                const int coef_res = static_cast<int>(br.read1());
                ics.tns.coef_res[w] = coef_res;
                for (int f = 0; f < n_filt; ++f) {
                    auto& fl = ics.tns.filt[w][f];
                    fl.length = static_cast<int>(br.read(6 - 2 * is8));
                    fl.order = static_cast<int>(br.read(5 - 2 * is8));
                    if (br.error || fl.order > max_order) return false;
                    if (fl.order > 0) {
                        fl.direction = static_cast<int>(br.read1());
                        fl.compress = static_cast<int>(br.read1());
                        const int coef_len = coef_res + 3 - fl.compress;
                        for (int i = 0; i < fl.order; ++i) {
                            fl.raw_coef[i] = static_cast<int>(br.read(coef_len));
                        }
                    }
                }
            }
        }
    }

    // 5. gain_control_data (aac-ssr unsupported)
    ics.gain_control_present = br.read1() != 0;
    if (ics.gain_control_present || br.error) return false;

    // 6. spectral_data
    std::memset(ics.coeffs, 0, sizeof(ics.coeffs));
    const int win_limit = (info.window_sequence == 2) ? 128 : 1024;
    int win_base = 0;
    for (int g = 0; g < info.num_window_groups; ++g) {
        const int glen = info.group_len[g];
        for (int sfb = 0; sfb < info.max_sfb; ++sfb) {
            const uint8_t cb = ics.band_type[g][sfb];
            if (cb == 0 || cb >= 12) continue;
            const int off = static_cast<int>(info.swb_offset[sfb]);
            const int width = static_cast<int>(info.swb_offset[sfb + 1]) - off;
            if (off < 0 || width <= 0 || off + width > win_limit) return false;
            if ((cb <= 4 && (static_cast<unsigned>(width) & 3u) != 0u) ||
                (cb >= 5 && (static_cast<unsigned>(width) & 1u) != 0u)) return false;

            const auto& trie = t.spec_trie[cb];
            for (int w = 0; w < glen; ++w) {
                int16_t* dst = ics.coeffs + (win_base + w) * 128 + off;
                if (cb <= 2) {
                    for (int i = 0; i < width; i += 4) {
                        const int sym = br.decode_huff(trie);
                        if (sym < 0) return false;
                        dst[i]     = static_cast<int16_t>((sym / 27) - 1);
                        dst[i + 1] = static_cast<int16_t>(((sym / 9) % 3) - 1);
                        dst[i + 2] = static_cast<int16_t>(((sym / 3) % 3) - 1);
                        dst[i + 3] = static_cast<int16_t>((sym % 3) - 1);
                    }
                } else if (cb <= 4) {
                    for (int i = 0; i < width; i += 4) {
                        const int sym = br.decode_huff(trie);
                        if (sym < 0) return false;
                        int v[4] = {sym / 27, (sym / 9) % 3, (sym / 3) % 3, sym % 3};
                        for (int j = 0; j < 4; ++j) {
                            if (v[j] != 0 && br.read1() != 0) v[j] = -v[j];
                            dst[i + j] = static_cast<int16_t>(v[j]);
                        }
                    }
                } else if (cb <= 6) {
                    for (int i = 0; i < width; i += 2) {
                        const int sym = br.decode_huff(trie);
                        if (sym < 0) return false;
                        dst[i]     = static_cast<int16_t>((sym / 9) - 4);
                        dst[i + 1] = static_cast<int16_t>((sym % 9) - 4);
                    }
                } else if (cb <= 8) {
                    for (int i = 0; i < width; i += 2) {
                        const int sym = br.decode_huff(trie);
                        if (sym < 0) return false;
                        int v0 = sym / 8, v1 = sym % 8;
                        if (v0 != 0 && br.read1() != 0) v0 = -v0;
                        if (v1 != 0 && br.read1() != 0) v1 = -v1;
                        dst[i]     = static_cast<int16_t>(v0);
                        dst[i + 1] = static_cast<int16_t>(v1);
                    }
                } else if (cb <= 10) {
                    for (int i = 0; i < width; i += 2) {
                        const int sym = br.decode_huff(trie);
                        if (sym < 0) return false;
                        int v0 = sym / 13, v1 = sym % 13;
                        if (v0 != 0 && br.read1() != 0) v0 = -v0;
                        if (v1 != 0 && br.read1() != 0) v1 = -v1;
                        dst[i]     = static_cast<int16_t>(v0);
                        dst[i + 1] = static_cast<int16_t>(v1);
                    }
                } else {
                    for (int i = 0; i < width; i += 2) {
                        const int sym = br.decode_huff(trie);
                        if (sym < 0) return false;
                        int v0 = sym / 17, v1 = sym % 17;
                        const int s0 = v0 != 0 ? static_cast<int>(br.read1()) : 0;
                        const int s1 = v1 != 0 ? static_cast<int>(br.read1()) : 0;
                        if (v0 == 16) {
                            v0 = read_escape(br);
                            if (v0 < 0) return false;
                        }
                        if (v1 == 16) {
                            v1 = read_escape(br);
                            if (v1 < 0) return false;
                        }
                        dst[i]     = static_cast<int16_t>(s0 ? -v0 : v0);
                        dst[i + 1] = static_cast<int16_t>(s1 ? -v1 : v1);
                    }
                }
            }
        }
        win_base += glen;
    }
    return !br.error;
}

struct AdtsCrc16 {
    uint16_t crc = 0xFFFFu;

    void feed_bit(uint32_t bit) {
        const uint16_t top = static_cast<uint16_t>((static_cast<unsigned>(crc) >> 15u) & 1u);
        crc = static_cast<uint16_t>(static_cast<unsigned>(crc) << 1u);
        if ((top ^ static_cast<uint16_t>(bit & 1u)) != 0u) crc ^= 0x8005u;
    }

    void feed_bytes(const uint8_t* data, std::size_t n) {
        for (std::size_t i = 0; i < n; ++i) {
            const uint32_t b = data[i];
            for (int k = 7; k >= 0; --k) feed_bit(b >> static_cast<unsigned>(k));
        }
    }

    void feed_region(const uint8_t* data, std::size_t start_bit, std::size_t end_bit, std::size_t max_bits) {
        const std::size_t len = (end_bit > start_bit) ? (end_bit - start_bit) : 0u;
        const std::size_t take = (max_bits == 0u) ? len : std::min(len, max_bits);
        for (std::size_t i = 0; i < take; ++i) {
            const std::size_t p = start_bit + i;
            feed_bit((static_cast<uint32_t>(data[p >> 3u]) >> (7u - (p & 7u))) & 1u);
        }
        if (max_bits > 0u && take < max_bits) {
            for (std::size_t i = take; i < max_bits; ++i) feed_bit(0u);
        }
    }
};

struct CrcRegion {
    std::size_t start_bit = 0;
    std::size_t end_bit = 0;
    std::size_t max_bits = 0; // 0 = full region
};

// extension types 0 and 1 are padding only with their standard filler: some encoders write
// version strings there (e.g. libfaac, which decoders use to skip priming samples)
bool is_padding_fill(const std::vector<uint8_t>& bytes) {
    if (bytes.empty()) return true;
    if (bytes[0] != 0x00u && bytes[0] != 0x10u) return false;
    const uint8_t filler = (bytes[0] == 0x10u) ? 0xA5u : 0x00u;
    return std::all_of(bytes.begin() + 1, bytes.end(),
                       [filler](uint8_t b) { return b == filler || b == 0u; });
}

bool parse_raw_data_block(BitReader& br, std::vector<Element>& elems, int sf_idx,
                          std::vector<CrcRegion>* crc_regions = nullptr) {
    elems.clear();
    if (crc_regions) crc_regions->clear();
    while (true) {
        const uint32_t id = br.read(3);
        if (br.error) return false;
        if (id == 7u) break;
        if (elems.size() >= kMaxElementsPerFrame) return false;

        Element el;
        if (id == 0u || id == 3u) {
            const std::size_t reg1_start = br.pos;
            el.kind = (id == 0u) ? Element::SCE : Element::LFE;
            el.tag = static_cast<uint8_t>(br.read(4));
            if (br.error || !parse_ics(br, el.ch[0], false, sf_idx)) return false;
            if (crc_regions) crc_regions->push_back({reg1_start, br.pos, 192u});
            elems.push_back(std::move(el));
        } else if (id == 1u) {
            const std::size_t reg1_start = br.pos;
            el.kind = Element::CPE;
            el.tag = static_cast<uint8_t>(br.read(4));
            el.common_window = br.read1() != 0;
            if (el.common_window) {
                if (!parse_ics_info(br, el.ch[0].info, sf_idx)) return false;
                el.ch[1].info = el.ch[0].info;
                el.ms_mask_present = static_cast<uint8_t>(br.read(2));
                if (br.error || el.ms_mask_present == 3u) return false;
                if (el.ms_mask_present == 1u) {
                    for (int g = 0; g < el.ch[0].info.num_window_groups; ++g) {
                        for (int sfb = 0; sfb < el.ch[0].info.max_sfb; ++sfb) {
                            el.ms_mask[g][sfb] = static_cast<uint8_t>(br.read1());
                        }
                    }
                }
            }
            if (br.error) return false;
            if (!parse_ics(br, el.ch[0], el.common_window, sf_idx)) return false;
            const std::size_t reg2_start = br.pos;
            if (!parse_ics(br, el.ch[1], el.common_window, sf_idx)) return false;
            const std::size_t reg_end = br.pos;
            if (crc_regions) {
                // iso/iec 13818-7: region 1 (192 bits from tag) ends before region 2 (128 bits from ics[1])
                crc_regions->push_back({reg1_start, reg_end, 192u});
                crc_regions->push_back({reg2_start, reg_end, 128u});
            }
            elems.push_back(std::move(el));
        } else if (id == 4u) {
            const std::size_t reg_start = br.pos;
            el.kind = Element::DSE;
            el.tag = static_cast<uint8_t>(br.read(4));
            el.dse_byte_align = br.read1() != 0;
            int cnt = static_cast<int>(br.read(8));
            if (cnt == 255) {
                el.dse_had_escape = true;
                cnt += static_cast<int>(br.read(8));
            }
            if (br.error) return false;
            if (el.dse_byte_align) br.align_byte();
            el.dse_bytes.resize(static_cast<std::size_t>(cnt));
            for (int i = 0; i < cnt; ++i) {
                el.dse_bytes[static_cast<std::size_t>(i)] = static_cast<uint8_t>(br.read(8));
            }
            if (br.error) return false;
            if (crc_regions) crc_regions->push_back({reg_start, br.pos, 0u});
            elems.push_back(std::move(el));
        } else if (id == 6u) {
            el.kind = Element::FIL;
            int cnt = static_cast<int>(br.read(4));
            if (cnt == 15) {
                el.fil_had_escape = true;
                cnt += static_cast<int>(br.read(8)) - 1;
            }
            if (br.error || cnt < 0) return false;
            el.fil_bytes.resize(static_cast<std::size_t>(cnt));
            for (int i = 0; i < cnt; ++i) {
                el.fil_bytes[static_cast<std::size_t>(i)] = static_cast<uint8_t>(br.read(8));
            }
            if (br.error) return false;
            el.fil_is_pure_padding = is_padding_fill(el.fil_bytes);
            elems.push_back(std::move(el));
        } else {
            return false;
        }
    }
    br.align_byte();
    return !br.error && br.pos == br.total_bits;
}

int tns_bit_len(const Ics& ics) {
    if (!ics.tns_present) return 0;
    const int is8 = (ics.info.window_sequence == 2) ? 1 : 0;
    int bits = 0;
    for (int w = 0; w < ics.info.num_windows; ++w) {
        const int nf = ics.tns.n_filt[w];
        bits += 2 - is8;
        if (nf == 0) continue;
        bits += 1;
        const int cr = ics.tns.coef_res[w];
        for (int f = 0; f < nf; ++f) {
            const auto& fl = ics.tns.filt[w][f];
            bits += (6 - 2 * is8) + (5 - 2 * is8);
            if (fl.order > 0) bits += 2 + fl.order * (cr + 3 - fl.compress);
        }
    }
    return bits;
}

void write_tns(BitWriter& bw, const Ics& ics) {
    const int is8 = (ics.info.window_sequence == 2) ? 1 : 0;
    for (int w = 0; w < ics.info.num_windows; ++w) {
        const int nf = ics.tns.n_filt[w];
        bw.write(static_cast<uint32_t>(nf), 2 - is8);
        if (nf == 0) continue;
        const int cr = ics.tns.coef_res[w];
        bw.write1(static_cast<uint32_t>(cr));
        for (int f = 0; f < nf; ++f) {
            const auto& fl = ics.tns.filt[w][f];
            bw.write(static_cast<uint32_t>(fl.length), 6 - 2 * is8);
            bw.write(static_cast<uint32_t>(fl.order), 5 - 2 * is8);
            if (fl.order > 0) {
                bw.write1(static_cast<uint32_t>(fl.direction));
                bw.write1(static_cast<uint32_t>(fl.compress));
                const int cl = cr + 3 - fl.compress;
                for (int i = 0; i < fl.order; ++i) {
                    bw.write(static_cast<uint32_t>(fl.raw_coef[i]), cl);
                }
            }
        }
    }
}

int measure_ics_bits(const Ics& ics, bool common_window) {
    const auto& info = ics.info;
    int bits = 8;
    if (!common_window) bits += (info.window_sequence == 2) ? 15 : 11;

    const int sect_bits = (info.window_sequence == 2) ? 3 : 5;
    const int sect_esc = static_cast<int>((1u << static_cast<unsigned>(sect_bits)) - 1u);
    for (int g = 0; g < info.num_window_groups; ++g) {
        for (const auto& sec : ics.sections[g]) {
            bits += 4 + sect_bits * (1 + static_cast<int>(sec.len) / sect_esc);
        }
    }

    int sf_cur = static_cast<int>(ics.global_gain);
    int is_cur = 0;
    std::size_t ni = 0;
    bool noise_first = true;
    for (int g = 0; g < info.num_window_groups; ++g) {
        for (int sfb = 0; sfb < info.max_sfb; ++sfb) {
            const uint8_t cb = ics.band_type[g][sfb];
            if (cb == 0) continue;
            if (cb == 14 || cb == 15) {
                const int diff = ics.is_abs[g][sfb] - is_cur;
                if (diff < -60 || diff > 60) return kInf;
                bits += static_cast<int>(ff_aac_scalefactor_bits[diff + 60]);
                is_cur = ics.is_abs[g][sfb];
            } else if (cb == 13) {
                if (noise_first) {
                    noise_first = false;
                    bits += 9;
                } else {
                    if (ni >= ics.noise_deltas.size()) return kInf;
                    bits += static_cast<int>(ff_aac_scalefactor_bits[ics.noise_deltas[ni++]]);
                }
            } else {
                const int diff = ics.sf_abs[g][sfb] - sf_cur;
                if (diff < -60 || diff > 60) return kInf;
                bits += static_cast<int>(ff_aac_scalefactor_bits[diff + 60]);
                sf_cur = ics.sf_abs[g][sfb];
            }
        }
    }

    bits += 1 + (ics.pulse_present ? static_cast<int>(ics.pulse_bits.len) : 0);
    bits += 1 + tns_bit_len(ics);
    bits += 1;

    int win_base = 0;
    for (int g = 0; g < info.num_window_groups; ++g) {
        const int glen = info.group_len[g];
        for (int sfb = 0; sfb < info.max_sfb; ++sfb) {
            const uint8_t cb = ics.band_type[g][sfb];
            if (cb == 0 || cb >= 12) continue;
            const int off = static_cast<int>(info.swb_offset[sfb]);
            const int width = static_cast<int>(info.swb_offset[sfb + 1]) - off;
            for (int w = 0; w < glen; ++w) {
                bits += band_spectral_bits(ics.coeffs + (win_base + w) * 128 + off, width, cb);
            }
        }
        win_base += glen;
    }
    return bits;
}

void write_ics(BitWriter& bw, const BitReader& orig_br, const Ics& ics, bool common_window) {
    bw.write(ics.global_gain, 8);
    const auto& info = ics.info;
    if (!common_window) write_ics_info(bw, info);

    const int sect_bits = (info.window_sequence == 2) ? 3 : 5;
    const int sect_esc = static_cast<int>((1u << static_cast<unsigned>(sect_bits)) - 1u);
    for (int g = 0; g < info.num_window_groups; ++g) {
        for (const auto& sec : ics.sections[g]) {
            bw.write(sec.cb, 4);
            int rem = static_cast<int>(sec.len);
            while (rem >= sect_esc) {
                bw.write(static_cast<uint32_t>(sect_esc), sect_bits);
                rem -= sect_esc;
            }
            bw.write(static_cast<uint32_t>(rem), sect_bits);
        }
    }

    int sf_cur = static_cast<int>(ics.global_gain);
    int is_cur = 0;
    std::size_t ni = 0;
    bool noise_first = true;
    for (int g = 0; g < info.num_window_groups; ++g) {
        for (int sfb = 0; sfb < info.max_sfb; ++sfb) {
            const uint8_t cb = ics.band_type[g][sfb];
            if (cb == 0) continue;
            if (cb == 14 || cb == 15) {
                const int sym = (ics.is_abs[g][sfb] - is_cur) + 60;
                bw.write(ff_aac_scalefactor_code[sym], static_cast<int>(ff_aac_scalefactor_bits[sym]));
                is_cur = ics.is_abs[g][sfb];
            } else if (cb == 13) {
                if (noise_first) {
                    noise_first = false;
                    bw.write(static_cast<uint32_t>(ics.first_noise_9bit), 9);
                } else {
                    const int sym = ics.noise_deltas[ni++];
                    bw.write(ff_aac_scalefactor_code[sym], static_cast<int>(ff_aac_scalefactor_bits[sym]));
                }
            } else {
                const int sym = (ics.sf_abs[g][sfb] - sf_cur) + 60;
                bw.write(ff_aac_scalefactor_code[sym], static_cast<int>(ff_aac_scalefactor_bits[sym]));
                sf_cur = ics.sf_abs[g][sfb];
            }
        }
    }

    bw.write1(ics.pulse_present ? 1u : 0u);
    if (ics.pulse_present) bw.write_slice(orig_br, ics.pulse_bits.start, ics.pulse_bits.len);
    bw.write1(ics.tns_present ? 1u : 0u);
    if (ics.tns_present) write_tns(bw, ics);
    bw.write1(0);

    int win_base = 0;
    for (int g = 0; g < info.num_window_groups; ++g) {
        const int glen = info.group_len[g];
        for (int sfb = 0; sfb < info.max_sfb; ++sfb) {
            const uint8_t cb = ics.band_type[g][sfb];
            if (cb == 0 || cb >= 12) continue;
            const int off = static_cast<int>(info.swb_offset[sfb]);
            const int width = static_cast<int>(info.swb_offset[sfb + 1]) - off;
            for (int w = 0; w < glen; ++w) {
                write_band_spectral(bw, ics.coeffs + (win_base + w) * 128 + off, width, cb);
            }
        }
        win_base += glen;
    }
}

void serialize_raw_data_block(BitWriter& bw, const BitReader& orig_br,
                              const std::vector<Element>& elems,
                              bool strip_fil, bool roundtrip_mode) {
    for (const auto& el : elems) {
        if (el.kind == Element::FIL) {
            if (strip_fil && el.fil_is_pure_padding) continue;
            bw.write(6, 3);
            const int cnt = static_cast<int>(el.fil_bytes.size());
            if (cnt >= 15 || (roundtrip_mode && el.fil_had_escape)) {
                bw.write(15, 4);
                bw.write(static_cast<uint32_t>(cnt - 14), 8);
            } else {
                bw.write(static_cast<uint32_t>(cnt), 4);
            }
            for (uint8_t b : el.fil_bytes) bw.write(b, 8);
        } else if (el.kind == Element::DSE) {
            bw.write(4, 3);
            bw.write(el.tag, 4);
            bw.write1(el.dse_byte_align ? 1u : 0u);
            const int cnt = static_cast<int>(el.dse_bytes.size());
            if (cnt >= 255 || (roundtrip_mode && el.dse_had_escape)) {
                bw.write(255, 8);
                bw.write(static_cast<uint32_t>(cnt - 255), 8);
            } else {
                bw.write(static_cast<uint32_t>(cnt), 8);
            }
            if (el.dse_byte_align) bw.align_byte();
            for (uint8_t b : el.dse_bytes) bw.write(b, 8);
        } else if (el.kind == Element::SCE || el.kind == Element::LFE) {
            bw.write(el.kind == Element::SCE ? 0u : 3u, 3);
            bw.write(el.tag, 4);
            write_ics(bw, orig_br, el.ch[0], false);
        } else if (el.kind == Element::CPE) {
            bw.write(1, 3);
            bw.write(el.tag, 4);
            bw.write1(el.common_window ? 1u : 0u);
            if (el.common_window) {
                write_ics_info(bw, el.ch[0].info);
                bw.write(el.ms_mask_present, 2);
                if (el.ms_mask_present == 1u) {
                    for (int g = 0; g < el.ch[0].info.num_window_groups; ++g) {
                        for (int sfb = 0; sfb < el.ch[0].info.max_sfb; ++sfb) {
                            bw.write1(el.ms_mask[g][sfb]);
                        }
                    }
                }
            }
            write_ics(bw, orig_br, el.ch[0], el.common_window);
            write_ics(bw, orig_br, el.ch[1], el.common_window);
        }
    }
    bw.write(7, 3);
    bw.align_byte();
}

bool band_has_nonzero_coeffs(const Ics& ics, int g, int sfb, int win_base) {
    const int off = static_cast<int>(ics.info.swb_offset[sfb]);
    const int width = static_cast<int>(ics.info.swb_offset[sfb + 1]) - off;
    const int glen = ics.info.group_len[g];
    for (int w = 0; w < glen; ++w) {
        const int16_t* c = ics.coeffs + (win_base + w) * 128 + off;
        for (int i = 0; i < width; ++i) {
            if (c[i] != 0) return true;
        }
    }
    return false;
}

void rebuild_sections_from_band_type(Ics& ics) {
    for (int g = 0; g < ics.info.num_window_groups; ++g) {
        ics.sections[g].clear();
        int k = 0;
        while (k < ics.info.max_sfb) {
            const uint8_t cb = ics.band_type[g][k];
            int len = 1;
            while (k + len < ics.info.max_sfb && ics.band_type[g][k + len] == cb) ++len;
            ics.sections[g].push_back({cb, static_cast<uint8_t>(len)});
            k += len;
        }
    }
}

void optimize_ics_dp(Ics& ics, bool common_window, uint64_t& dp_saved_bits,
                     const Ics* cpe_ch0 = nullptr) {
    const int before = measure_ics_bits(ics, common_window);
    if (before >= kInf || ics.info.max_sfb == 0) return;
    Ics cand = ics;
    const auto& info = cand.info;

    static constexpr int kLav[12] = {0, 1, 1, 2, 2, 4, 4, 7, 7, 12, 12, 8191};
    const int sect_bits = (info.window_sequence == 2) ? 3 : 5;
    const int sect_esc = static_cast<int>((1u << static_cast<unsigned>(sect_bits)) - 1u);
    const int G = info.num_window_groups;
    const int S = info.max_sfb;

    bool is_nonzero[8][64]{};
    bool is_droppable[8][64]{};
    int win_base = 0;
    for (int g = 0; g < G; ++g) {
        const int glen = info.group_len[g];
        for (int sfb = 0; sfb < S; ++sfb) {
            const uint8_t orig_cb = cand.band_type[g][sfb];
            if (cpe_ch0 && (orig_cb == 14 || orig_cb == 15)) {
                const uint8_t cb0 = cpe_ch0->band_type[g][sfb];
                if (cb0 == 0 || (cb0 >= 1 && cb0 <= 11 && !band_has_nonzero_coeffs(*cpe_ch0, g, sfb, win_base))) {
                    is_droppable[g][sfb] = true;
                }
            }
            if (orig_cb >= 1 && orig_cb <= 11) {
                is_nonzero[g][sfb] = band_has_nonzero_coeffs(cand, g, sfb, win_base);
            }
        }
        win_base += glen;
    }

    win_base = 0;
    for (int g = 0; g < G; ++g) {
        const int glen = info.group_len[g];
        int band_cost[16][64];
        for (int cb = 0; cb < 16; ++cb) {
            for (int sfb = 0; sfb < S; ++sfb) band_cost[cb][sfb] = kInf;
        }

        for (int sfb = 0; sfb < S; ++sfb) {
            const uint8_t orig_cb = cand.band_type[g][sfb];
            const int off = static_cast<int>(info.swb_offset[sfb]);
            const int width = static_cast<int>(info.swb_offset[sfb + 1]) - off;

            int max_abs = 0;
            if (is_nonzero[g][sfb]) {
                for (int w = 0; w < glen; ++w) {
                    const int16_t* c = cand.coeffs + (win_base + w) * 128 + off;
                    for (int i = 0; i < width; ++i) {
                        const int a = std::abs(c[i]);
                        if (a > max_abs) max_abs = a;
                    }
                }
            }

            for (int cb = 0; cb < 16; ++cb) {
                int cost = kInf;
                if (orig_cb >= 13) {
                    if (is_droppable[g][sfb]) {
                        if (cb == 0) cost = 0;
                        else if (cb == orig_cb) cost = 1;
                    } else if (cb == orig_cb) {
                        cost = 0;
                    }
                } else if (is_nonzero[g][sfb]) {
                    if (cb >= 1 && cb <= 11 && max_abs <= kLav[cb]) {
                        int b = 0;
                        for (int w = 0; w < glen; ++w) {
                            b += band_spectral_bits(cand.coeffs + (win_base + w) * 128 + off,
                                                    width, static_cast<uint8_t>(cb));
                        }
                        cost = b;
                    }
                } else {
                    if (cb == 0) {
                        cost = 0;
                    } else if (cb >= 1 && cb <= 11) {
                        int b = 0;
                        for (int w = 0; w < glen; ++w) {
                            b += band_spectral_bits(cand.coeffs + (win_base + w) * 128 + off,
                                                    width, static_cast<uint8_t>(cb));
                        }
                        cost = b + 1;
                    }
                }
                band_cost[cb][sfb] = cost;
            }
        }

        int dp[65];
        int prev_pos[65]{};
        uint8_t prev_cb[65]{};
        for (int i = 0; i <= S; ++i) dp[i] = kInf;
        dp[0] = 0;
        for (int start = 0; start < S; ++start) {
            if (dp[start] >= kInf) continue;
            for (int cb = 0; cb < 16; ++cb) {
                if (cb == 12) continue;
                int seg_cost = 0;
                for (int end = start + 1; end <= S; ++end) {
                    const int c = band_cost[cb][end - 1];
                    if (c >= kInf) break;
                    seg_cost += c;
                    const int len = end - start;
                    const int hdr = 4 + sect_bits * (1 + len / sect_esc);
                    const int tot = dp[start] + hdr + seg_cost;
                    if (tot < dp[end]) {
                        dp[end] = tot;
                        prev_pos[end] = start;
                        prev_cb[end] = static_cast<uint8_t>(cb);
                    }
                }
            }
        }

        if (dp[S] < kInf) {
            std::vector<Section> secs;
            int cur = S;
            while (cur > 0) {
                const int st_pos = prev_pos[cur];
                const uint8_t cb = prev_cb[cur];
                secs.push_back({cb, static_cast<uint8_t>(cur - st_pos)});
                for (int i = st_pos; i < cur; ++i) cand.band_type[g][i] = cb;
                cur = st_pos;
            }
            std::reverse(secs.begin(), secs.end());
            cand.sections[g] = std::move(secs);
        }
        win_base += glen;
    }

    int first_real_sf = static_cast<int>(cand.global_gain);
    bool found_real = false;
    for (int g = 0; g < G && !found_real; ++g) {
        for (int sfb = 0; sfb < S; ++sfb) {
            const uint8_t cb = cand.band_type[g][sfb];
            if (cb >= 1 && cb <= 11 && is_nonzero[g][sfb]) {
                first_real_sf = cand.sf_abs[g][sfb];
                found_real = true;
                break;
            }
        }
    }
    int sf_cur = first_real_sf;
    int is_cur = 0;
    for (int g = 0; g < G; ++g) {
        for (int sfb = 0; sfb < S; ++sfb) {
            const uint8_t cb = cand.band_type[g][sfb];
            if (cb >= 1 && cb <= 11) {
                if (!is_nonzero[g][sfb]) cand.sf_abs[g][sfb] = sf_cur;
                else sf_cur = cand.sf_abs[g][sfb];
            } else if (cb == 14 || cb == 15) {
                if (is_droppable[g][sfb]) cand.is_abs[g][sfb] = is_cur;
                else is_cur = cand.is_abs[g][sfb];
            }
        }
    }

    const int after = measure_ics_bits(cand, common_window);
    if (after < before) {
        dp_saved_bits += static_cast<uint64_t>(before - after);
        ics = std::move(cand);
    }
}

void optimize_global_gain(Ics& ics, bool common_window, uint64_t& gg_saved_bits) {
    int first_sf = -1;
    for (int g = 0; g < ics.info.num_window_groups && first_sf < 0; ++g) {
        for (int sfb = 0; sfb < ics.info.max_sfb; ++sfb) {
            const uint8_t cb = ics.band_type[g][sfb];
            if (cb >= 1 && cb <= 11) {
                first_sf = ics.sf_abs[g][sfb];
                break;
            }
        }
    }
    if (first_sf < 0 || first_sf == static_cast<int>(ics.global_gain)) return;

    const int dg = first_sf - static_cast<int>(ics.global_gain);
    if (ics.has_noise) {
        const int new_noise = ics.first_noise_9bit - dg;
        if (new_noise < 0 || new_noise > 511) return;
    }

    const int before = measure_ics_bits(ics, common_window);
    Ics cand = ics;
    cand.global_gain = static_cast<uint8_t>(first_sf);
    if (cand.has_noise) cand.first_noise_9bit -= dg;
    const int after = measure_ics_bits(cand, common_window);
    if (after < before) {
        gg_saved_bits += static_cast<uint64_t>(before - after);
        ics = std::move(cand);
    }
}

bool band_hit_by_pulse(const Ics& ics, int sfb) {
    if (!ics.pulse_present) return false;
    const int lo = static_cast<int>(ics.info.swb_offset[sfb]);
    const int hi = static_cast<int>(ics.info.swb_offset[sfb + 1]);
    for (int i = 0; i < ics.num_pulse; ++i) {
        if (ics.pulse_pos[i] >= lo && ics.pulse_pos[i] < hi) return true;
    }
    return false;
}

bool bin_guaranteed_zero_before_tns(const Element& el, int ch_idx, int w, int sfb) {
    const Ics& ics = el.ch[ch_idx];
    if (sfb >= ics.info.max_sfb) return true;
    int g = 0, wb = 0;
    for (; g < ics.info.num_window_groups; ++g) {
        if (w < wb + ics.info.group_len[g]) break;
        wb += ics.info.group_len[g];
    }
    if (g >= ics.info.num_window_groups) return true;

    auto single_ch_zero = [&](const Ics& c) {
        const uint8_t cb = c.band_type[g][sfb];
        if (band_hit_by_pulse(c, sfb)) return false;
        if (cb == 0) return true;
        if (cb >= 13) return false;
        const int off = static_cast<int>(c.info.swb_offset[sfb]);
        const int width = static_cast<int>(c.info.swb_offset[sfb + 1]) - off;
        const int16_t* p = c.coeffs + w * 128 + off;
        for (int i = 0; i < width; ++i) {
            if (p[i] != 0) return false;
        }
        return true;
    };

    if (el.kind != Element::CPE || !el.common_window) return single_ch_zero(ics);
    const uint8_t b0 = el.ch[0].band_type[g][sfb];
    const uint8_t b1 = el.ch[1].band_type[g][sfb];
    const bool ms = (el.ms_mask_present == 2u) || (el.ms_mask_present == 1u && el.ms_mask[g][sfb] != 0);
    // m/s applies whenever both channels are below noise_bt (including zero_bt == 0)
    if (ms && b0 <= 11 && b1 <= 11) {
        return single_ch_zero(el.ch[0]) && single_ch_zero(el.ch[1]);
    }
    if (ch_idx == 1 && (b1 == 14 || b1 == 15)) {
        return single_ch_zero(el.ch[0]);
    }
    return single_ch_zero(ics);
}

void optimize_tns(Element& el, int ch_idx, int sf_idx, uint64_t& tns_saved_bits) {
    Ics& ics = el.ch[ch_idx];
    if (!ics.tns_present || ics.pulse_present) return;
    const int before = tns_bit_len(ics);
    Ics cand = ics;
    const bool is8 = (cand.info.window_sequence == 2);
    const int tns_max = is8 ? static_cast<int>(kTnsMaxBands128[sf_idx])
                            : static_cast<int>(kTnsMaxBands1024[sf_idx]);
    const int mmm = std::min<int>(tns_max, cand.info.max_sfb);

    bool any_window_active = false;
    for (int w = 0; w < cand.info.num_windows; ++w) {
        const int nf = cand.tns.n_filt[w];
        if (nf == 0) continue;
        const int cr = cand.tns.coef_res[w];
        int bottom = cand.info.num_swb;
        for (int f = 0; f < nf; ++f) {
            auto& fl = cand.tns.filt[w][f];
            const int top = bottom;
            bottom = std::max(0, top - fl.length);
            if (fl.order <= 0) continue;

            while (fl.order > 0 && fl.raw_coef[fl.order - 1] == 0) fl.order--;

            const int sfb_lo = std::min(bottom, mmm);
            const int sfb_hi = std::min(top, mmm);
            bool all_zero = true;
            for (int sfb = sfb_lo; sfb < sfb_hi; ++sfb) {
                if (!bin_guaranteed_zero_before_tns(el, ch_idx, w, sfb)) {
                    all_zero = false;
                    break;
                }
            }
            if (all_zero) fl.order = 0;

            if (fl.order > 0 && fl.compress == 0) {
                bool can_comp = true;
                for (int i = 0; i < fl.order; ++i) {
                    const int c = fl.raw_coef[i];
                    if (cr == 0) {
                        if (!(c <= 1 || c >= 6)) { can_comp = false; break; }
                    } else {
                        if (!(c <= 3 || c >= 12)) { can_comp = false; break; }
                    }
                }
                if (can_comp) {
                    for (int i = 0; i < fl.order; ++i) {
                        const int c = fl.raw_coef[i];
                        if (cr == 0) fl.raw_coef[i] = (c <= 1) ? c : (c - 4);
                        else         fl.raw_coef[i] = (c <= 3) ? c : (c - 8);
                    }
                    fl.compress = 1;
                }
            }
        }
        while (cand.tns.n_filt[w] > 0 &&
               cand.tns.filt[w][cand.tns.n_filt[w] - 1].order == 0) {
            cand.tns.n_filt[w]--;
        }
        if (cand.tns.n_filt[w] > 0) any_window_active = true;
    }
    if (!any_window_active) cand.tns_present = false;

    const int after = tns_bit_len(cand);
    if (after < before) {
        tns_saved_bits += static_cast<uint64_t>(before - after);
        ics = std::move(cand);
    }
}

int last_needed_sfb(const Ics& ics, int sf_idx, const Ics* cpe_ch0 = nullptr) {
    if (ics.pulse_present) return ics.info.max_sfb;
    int last = 0;
    int win_base = 0;
    for (int g = 0; g < ics.info.num_window_groups; ++g) {
        for (int sfb = 0; sfb < ics.info.max_sfb; ++sfb) {
            const uint8_t cb = ics.band_type[g][sfb];
            bool needed = false;
            if (cb == 13) {
                needed = true;
            } else if (cb == 14 || cb == 15) {
                if (!cpe_ch0) {
                    needed = true;
                } else {
                    const uint8_t cb0 = cpe_ch0->band_type[g][sfb];
                    needed = (cb0 >= 13) ||
                             (cb0 >= 1 && cb0 <= 11 && band_has_nonzero_coeffs(*cpe_ch0, g, sfb, win_base));
                }
            } else if (cb >= 1 && cb <= 11) {
                needed = band_has_nonzero_coeffs(ics, g, sfb, win_base);
            }
            if (needed) last = std::max(last, sfb + 1);
        }
        win_base += ics.info.group_len[g];
    }
    if (ics.tns_present) {
        const bool is8 = (ics.info.window_sequence == 2);
        const int tns_max = is8 ? static_cast<int>(kTnsMaxBands128[sf_idx])
                                : static_cast<int>(kTnsMaxBands1024[sf_idx]);
        int max_tns_top = 0;
        for (int w = 0; w < ics.info.num_windows; ++w) {
            int bottom = ics.info.num_swb;
            for (int f = 0; f < ics.tns.n_filt[w]; ++f) {
                const int top = bottom;
                bottom = std::max(0, top - ics.tns.filt[w][f].length);
                if (ics.tns.filt[w][f].order > 0) max_tns_top = std::max(max_tns_top, top);
            }
        }
        const int tns_floor = std::min({tns_max, max_tns_top, static_cast<int>(ics.info.max_sfb)});
        last = std::max(last, tns_floor);
    }
    return last;
}

void shrink_ics_max_sfb(Ics& ics, int new_max_sfb) {
    if (new_max_sfb >= ics.info.max_sfb) return;
    ics.info.max_sfb = static_cast<uint8_t>(new_max_sfb);
    for (int g = 0; g < ics.info.num_window_groups; ++g) {
        std::vector<Section> trimmed;
        int k = 0;
        for (auto sec : ics.sections[g]) {
            if (k >= new_max_sfb) break;
            const int take = std::min<int>(sec.len, new_max_sfb - k);
            trimmed.push_back({sec.cb, static_cast<uint8_t>(take)});
            k += take;
        }
        ics.sections[g] = std::move(trimmed);
    }
}

int element_header_bits(const Element& el) {
    if (el.kind != Element::CPE) return 0;
    int bits = 1;
    if (el.common_window) {
        bits += (el.ch[0].info.window_sequence == 2) ? 15 : 11;
        bits += 2;
        if (el.ms_mask_present == 1u) {
            bits += el.ch[0].info.num_window_groups * el.ch[0].info.max_sfb;
        }
    }
    return bits;
}

int total_element_bits(const Element& el) {
    if (el.kind == Element::SCE || el.kind == Element::LFE) {
        return measure_ics_bits(el.ch[0], false);
    }
    if (el.kind == Element::CPE) {
        const int b0 = measure_ics_bits(el.ch[0], el.common_window);
        const int b1 = measure_ics_bits(el.ch[1], el.common_window);
        if (b0 >= kInf || b1 >= kInf) return kInf;
        return element_header_bits(el) + b0 + b1;
    }
    return 0;
}

bool can_merge_ics_groups(const Ics& ics, int g) {
    if (ics.has_noise) return false;
    int wb0 = 0;
    for (int i = 0; i < g; ++i) wb0 += ics.info.group_len[i];
    const int wb1 = wb0 + ics.info.group_len[g];
    for (int sfb = 0; sfb < ics.info.max_sfb; ++sfb) {
        const uint8_t cb0 = ics.band_type[g][sfb];
        const uint8_t cb1 = ics.band_type[g + 1][sfb];
        if (cb0 == 13 || cb1 == 13) return false;
        if (cb0 >= 14 || cb1 >= 14) {
            if (cb0 != cb1 || ics.is_abs[g][sfb] != ics.is_abs[g + 1][sfb]) return false;
            continue;
        }
        const bool nz0 = (cb0 >= 1 && cb0 <= 11) && band_has_nonzero_coeffs(ics, g, sfb, wb0);
        const bool nz1 = (cb1 >= 1 && cb1 <= 11) && band_has_nonzero_coeffs(ics, g + 1, sfb, wb1);
        if (nz0 && nz1 && ics.sf_abs[g][sfb] != ics.sf_abs[g + 1][sfb]) return false;
    }
    return true;
}

void merge_ics_groups_at(Ics& ics, int g) {
    int wb0 = 0;
    for (int i = 0; i < g; ++i) wb0 += ics.info.group_len[i];
    const int wb1 = wb0 + ics.info.group_len[g];

    // flip the scale_factor_grouping bit separating group g and g+1
    const int bit_pos = 7 - wb1;
    ics.info.scale_factor_grouping |= static_cast<uint8_t>(1u << static_cast<unsigned>(bit_pos));

    for (int sfb = 0; sfb < ics.info.max_sfb; ++sfb) {
        const uint8_t cb0 = ics.band_type[g][sfb];
        const uint8_t cb1 = ics.band_type[g + 1][sfb];
        if (cb0 >= 14) continue;
        const bool nz0 = (cb0 >= 1 && cb0 <= 11) && band_has_nonzero_coeffs(ics, g, sfb, wb0);
        const bool nz1 = (cb1 >= 1 && cb1 <= 11) && band_has_nonzero_coeffs(ics, g + 1, sfb, wb1);
        if (!nz0 && nz1) {
            ics.band_type[g][sfb] = cb1;
            ics.sf_abs[g][sfb] = ics.sf_abs[g + 1][sfb];
        } else if (nz0 && nz1) {
            ics.band_type[g][sfb] = std::max(cb0, cb1);
        } else if (!nz0 && !nz1) {
            ics.band_type[g][sfb] = 0;
        }
    }

    ics.info.group_len[g] += ics.info.group_len[g + 1];
    for (int i = g + 1; i + 1 < ics.info.num_window_groups; ++i) {
        ics.info.group_len[i] = ics.info.group_len[i + 1];
        std::memcpy(ics.band_type[i], ics.band_type[i + 1], sizeof(ics.band_type[i]));
        std::memcpy(ics.sf_abs[i], ics.sf_abs[i + 1], sizeof(ics.sf_abs[i]));
        std::memcpy(ics.is_abs[i], ics.is_abs[i + 1], sizeof(ics.is_abs[i]));
    }
    ics.info.num_window_groups--;
    rebuild_sections_from_band_type(ics);
}

void optimize_short_group_merging(Element& el, const Config& cfg, FrameResult& res) {
    auto try_merge_single = [&](Ics& ics) {
        if (ics.info.window_sequence != 2 || ics.info.num_window_groups <= 1) return;
        for (int g = 0; g + 1 < ics.info.num_window_groups; ) {
            if (!can_merge_ics_groups(ics, g)) { ++g; continue; }
            const int before = measure_ics_bits(ics, false);
            Ics cand = ics;
            merge_ics_groups_at(cand, g);
            uint64_t dummy = 0;
            if (cfg.optimize_sections) optimize_ics_dp(cand, false, dummy);
            if (cfg.optimize_global_gain) optimize_global_gain(cand, false, dummy);
            const int after = measure_ics_bits(cand, false);
            if (after < before) {
                res.group_merge_saved_bits += static_cast<uint64_t>(before - after);
                ics = std::move(cand);
            } else {
                ++g;
            }
        }
    };

    if (el.kind == Element::SCE || el.kind == Element::LFE) {
        try_merge_single(el.ch[0]);
        return;
    }
    if (el.kind != Element::CPE) return;

    if (!el.common_window) {
        try_merge_single(el.ch[0]);
        try_merge_single(el.ch[1]);
        return;
    }

    if (el.ch[0].info.window_sequence != 2 || el.ch[0].info.num_window_groups <= 1) return;
    for (int g = 0; g + 1 < el.ch[0].info.num_window_groups; ) {
        if (!can_merge_ics_groups(el.ch[0], g) || !can_merge_ics_groups(el.ch[1], g)) {
            ++g;
            continue;
        }
        bool ms_ok = true;
        uint8_t merged_ms[64]{};
        if (el.ms_mask_present == 1u) {
            int wb0 = 0;
            for (int i = 0; i < g; ++i) wb0 += el.ch[0].info.group_len[i];
            const int wb1 = wb0 + el.ch[0].info.group_len[g];
            for (int sfb = 0; sfb < el.ch[0].info.max_sfb; ++sfb) {
                auto group_active = [&](int grp, int wb) {
                    const uint8_t b0 = el.ch[0].band_type[grp][sfb];
                    const uint8_t b1 = el.ch[1].band_type[grp][sfb];
                    const bool a0 = (b0 >= 13) || (b0 >= 1 && b0 <= 11 && band_has_nonzero_coeffs(el.ch[0], grp, sfb, wb));
                    const bool a1 = (b1 >= 13) || (b1 >= 1 && b1 <= 11 && band_has_nonzero_coeffs(el.ch[1], grp, sfb, wb));
                    return a0 || a1;
                };
                const bool act0 = group_active(g, wb0);
                const bool act1 = group_active(g + 1, wb1);
                if (act0 && act1 && el.ms_mask[g][sfb] != el.ms_mask[g + 1][sfb]) {
                    ms_ok = false;
                    break;
                }
                merged_ms[sfb] = act0 ? el.ms_mask[g][sfb] : el.ms_mask[g + 1][sfb];
            }
        }
        if (!ms_ok) { ++g; continue; }

        const int before = total_element_bits(el);
        Element cand = el;
        merge_ics_groups_at(cand.ch[0], g);
        merge_ics_groups_at(cand.ch[1], g);
        if (cand.ms_mask_present == 1u) {
            std::memcpy(cand.ms_mask[g], merged_ms, sizeof(merged_ms));
            for (int i = g + 1; i < cand.ch[0].info.num_window_groups; ++i) {
                std::memcpy(cand.ms_mask[i], cand.ms_mask[i + 1], sizeof(cand.ms_mask[i]));
            }
        }
        uint64_t dummy = 0;
        if (cfg.optimize_sections) {
            optimize_ics_dp(cand.ch[0], true, dummy);
            optimize_ics_dp(cand.ch[1], true, dummy, &cand.ch[0]);
        }
        if (cfg.optimize_global_gain) {
            optimize_global_gain(cand.ch[0], true, dummy);
            optimize_global_gain(cand.ch[1], true, dummy);
        }
        const int after = total_element_bits(cand);
        if (after < before) {
            res.group_merge_saved_bits += static_cast<uint64_t>(before - after);
            el = std::move(cand);
        } else {
            ++g;
        }
    }
}

void optimize_element_pre_dp(Element& el, int sf_idx, const Config& cfg, FrameResult& res) {
    if (el.kind == Element::SCE || el.kind == Element::LFE) {
        if (cfg.optimize_tns) optimize_tns(el, 0, sf_idx, res.tns_saved_bits);
        if (cfg.optimize_headers) {
            const int before = measure_ics_bits(el.ch[0], false);
            const int need = last_needed_sfb(el.ch[0], sf_idx);
            if (need < el.ch[0].info.max_sfb) {
                Ics cand = el.ch[0];
                shrink_ics_max_sfb(cand, need);
                const int after = measure_ics_bits(cand, false);
                if (after < before) {
                    res.sfb_saved_bits += static_cast<uint64_t>(before - after);
                    el.ch[0] = std::move(cand);
                }
            }
        }
        return;
    }
    if (el.kind != Element::CPE) return;

    if (cfg.optimize_tns) {
        optimize_tns(el, 0, sf_idx, res.tns_saved_bits);
        optimize_tns(el, 1, sf_idx, res.tns_saved_bits);
    }

    if (!cfg.optimize_headers) return;

    if (!el.common_window && el.ch[0].info.equal_for_common(el.ch[1].info)) {
        const int before = total_element_bits(el);
        Element cand = el;
        cand.common_window = true;
        cand.ms_mask_present = 0;
        const int after = total_element_bits(cand);
        if (after < before) {
            res.cw_saved_bits += static_cast<uint64_t>(before - after);
            el = std::move(cand);
        }
    }

    {
        const int before = total_element_bits(el);
        Element cand = el;
        if (cand.common_window) {
            const int need = std::max(last_needed_sfb(cand.ch[0], sf_idx),
                                      last_needed_sfb(cand.ch[1], sf_idx, &cand.ch[0]));
            if (need < cand.ch[0].info.max_sfb) {
                shrink_ics_max_sfb(cand.ch[0], need);
                shrink_ics_max_sfb(cand.ch[1], need);
            }
        } else {
            const int n0 = last_needed_sfb(cand.ch[0], sf_idx);
            if (n0 < cand.ch[0].info.max_sfb) shrink_ics_max_sfb(cand.ch[0], n0);
            const int n1 = last_needed_sfb(cand.ch[1], sf_idx);
            if (n1 < cand.ch[1].info.max_sfb) shrink_ics_max_sfb(cand.ch[1], n1);
        }
        const int after = total_element_bits(cand);
        if (after < before) {
            res.sfb_saved_bits += static_cast<uint64_t>(before - after);
            el = std::move(cand);
        }
    }
}

void optimize_element_post_dp(Element& el, FrameResult& res) {
    if (el.kind != Element::CPE) return;
    if (el.common_window && el.ms_mask_present == 1u) {
        bool all0 = true, all1 = true, has_is = false;
        for (int g = 0; g < el.ch[0].info.num_window_groups; ++g) {
            for (int sfb = 0; sfb < el.ch[0].info.max_sfb; ++sfb) {
                const uint8_t b1 = el.ch[1].band_type[g][sfb];
                if (b1 == 14u || b1 == 15u) has_is = true;
                if (el.ch[0].band_type[g][sfb] == 0 && b1 == 0) continue;
                if (el.ms_mask[g][sfb] != 0) all0 = false;
                else all1 = false;
            }
        }
        // decoders disagree on whether ms_mask_present == 2 flips intensity stereo sign
        if (has_is) all1 = false;
        if (all0 || all1) {
            const int before = total_element_bits(el);
            Element cand = el;
            cand.ms_mask_present = all0 ? 0u : 2u;
            const int after = total_element_bits(cand);
            if (after < before) {
                res.ms_saved_bits += static_cast<uint64_t>(before - after);
                el = std::move(cand);
            }
        }
    }
}

// canonical spectral verifier: compares decoded state before imdct

struct CanonicalTnsFilter {
    int start_bin = 0;
    int end_bin = 0;
    int direction = 0;
    int coef_res = 0;
    std::vector<int> full_idx;

    bool operator==(const CanonicalTnsFilter& o) const {
        return start_bin == o.start_bin && end_bin == o.end_bin &&
               direction == o.direction && coef_res == o.coef_res &&
               full_idx == o.full_idx;
    }
};

struct CanonicalBand {
    uint8_t mode = 0; // 0=empty, 1=spectral, 2=is, 3=noise
    int sf = 0;
    int sign_or_ms = 0;
    int group_id = 0;
    std::vector<int16_t> coeffs;

    bool operator==(const CanonicalBand& o) const {
        return mode == o.mode && sf == o.sf && sign_or_ms == o.sign_or_ms &&
               group_id == o.group_id && coeffs == o.coeffs;
    }
};

struct CanonicalWindow {
    std::vector<CanonicalBand> bands;
    std::vector<CanonicalTnsFilter> tns;

    bool operator==(const CanonicalWindow& o) const {
        return bands == o.bands && tns == o.tns;
    }
};

struct CanonicalChannel {
    uint8_t window_sequence = 0;
    uint8_t window_shape = 0;
    bool pulse_present = false;
    std::vector<std::pair<int, int>> pulses;
    std::vector<CanonicalWindow> windows;

    bool operator==(const CanonicalChannel& o) const {
        return window_sequence == o.window_sequence &&
               window_shape == o.window_shape &&
               pulse_present == o.pulse_present &&
               pulses == o.pulses &&
               windows == o.windows;
    }
};

struct CanonicalElement {
    Element::Kind kind = Element::SCE;
    uint8_t tag = 0;
    std::vector<CanonicalChannel> chs;
    std::vector<uint8_t> raw_bytes;

    bool operator==(const CanonicalElement& o) const {
        return kind == o.kind && tag == o.tag && chs == o.chs && raw_bytes == o.raw_bytes;
    }
};

int canonical_tns_coef_idx(int raw, int coef_res, int compress) {
    if (compress == 0) return raw;
    if (coef_res == 0) return (raw <= 1) ? raw : (raw + 4);
    return (raw <= 3) ? raw : (raw + 8);
}

CanonicalChannel build_canonical_channel(const Element& el, int ch_idx, int sf_idx) {
    const Ics& ics = el.ch[ch_idx];
    CanonicalChannel out;
    out.window_sequence = ics.info.window_sequence;
    out.window_shape = ics.info.window_shape;
    out.pulse_present = ics.pulse_present;
    for (int i = 0; i < ics.num_pulse; ++i) {
        out.pulses.emplace_back(ics.pulse_pos[i], ics.pulse_amp[i]);
    }

    // precompute absolute noise energies per (g, sfb)
    int noise_energy[8][64]{};
    if (ics.has_noise) {
        int cur = static_cast<int>(ics.global_gain) - 90;
        bool first = true;
        std::size_t ni = 0;
        for (int g = 0; g < ics.info.num_window_groups; ++g) {
            for (int sfb = 0; sfb < ics.info.max_sfb; ++sfb) {
                if (ics.band_type[g][sfb] == 13) {
                    if (first) {
                        first = false;
                        cur += ics.first_noise_9bit - 256;
                    } else {
                        cur += ics.noise_deltas[ni++] - 60;
                    }
                    noise_energy[g][sfb] = cur;
                }
            }
        }
    }

    out.windows.resize(static_cast<std::size_t>(ics.info.num_windows));
    int wb = 0;
    for (int g = 0; g < ics.info.num_window_groups; ++g) {
        const int glen = ics.info.group_len[g];
        for (int wi = 0; wi < glen; ++wi) {
            const int w = wb + wi;
            auto& cw = out.windows[static_cast<std::size_t>(w)];
            cw.bands.resize(static_cast<std::size_t>(ics.info.num_swb));
            for (int sfb = 0; sfb < ics.info.max_sfb; ++sfb) {
                auto& b = cw.bands[static_cast<std::size_t>(sfb)];
                const uint8_t cb = ics.band_type[g][sfb];
                if (cb == 0) continue;

                const bool is_cpe_cw = (el.kind == Element::CPE && el.common_window);
                const bool ms = is_cpe_cw &&
                                ((el.ms_mask_present == 2u) ||
                                 (el.ms_mask_present == 1u && el.ms_mask[g][sfb] != 0));

                if (cb == 13) {
                    b.mode = 3;
                    b.sf = noise_energy[g][sfb];
                    b.sign_or_ms = ms ? 1 : 0;
                    b.group_id = g;
                } else if (cb == 14 || cb == 15) {
                    // intensity stereo on ch1: empty if ch0 is zero in this window/band
                    bool ch0_nz = false;
                    if (is_cpe_cw && ch_idx == 1) {
                        const uint8_t cb0 = el.ch[0].band_type[g][sfb];
                        if (cb0 == 13) {
                            ch0_nz = true;
                        } else if (cb0 >= 1 && cb0 <= 11) {
                            if (band_hit_by_pulse(el.ch[0], sfb)) {
                                ch0_nz = true;
                            } else {
                                const int off = static_cast<int>(ics.info.swb_offset[sfb]);
                                const int width = static_cast<int>(ics.info.swb_offset[sfb + 1]) - off;
                                const int16_t* p0 = el.ch[0].coeffs + w * 128 + off;
                                for (int i = 0; i < width; ++i) {
                                    if (p0[i] != 0) { ch0_nz = true; break; }
                                }
                            }
                        }
                    } else {
                        ch0_nz = true;
                    }
                    if (ch0_nz) {
                        b.mode = 2;
                        b.sf = ics.is_abs[g][sfb];
                        if (is_cpe_cw && el.ms_mask_present == 2u) {
                            // keep mode 2 distinct from modes 0/1 on intensity bands
                            b.sign_or_ms = (cb == 15) ? 2 : -2;
                        } else {
                            int sgn = (cb == 15) ? 1 : -1;
                            if (is_cpe_cw && el.ms_mask_present == 1u && el.ms_mask[g][sfb] != 0) {
                                sgn = -sgn;
                            }
                            b.sign_or_ms = sgn;
                        }
                    }
                } else {
                    const int off = static_cast<int>(ics.info.swb_offset[sfb]);
                    const int width = static_cast<int>(ics.info.swb_offset[sfb + 1]) - off;
                    const int16_t* p = ics.coeffs + w * 128 + off;
                    bool nz = band_hit_by_pulse(ics, sfb);
                    for (int i = 0; !nz && i < width; ++i) {
                        if (p[i] != 0) nz = true;
                    }
                    if (nz) {
                        b.mode = 1;
                        b.sf = ics.sf_abs[g][sfb];
                        const bool other_below_noise = !is_cpe_cw || el.ch[1 - ch_idx].band_type[g][sfb] <= 11;
                        b.sign_or_ms = (ms && other_below_noise) ? 1 : 0;
                        b.coeffs.assign(p, p + width);
                    }
                }
            }
        }
        wb += glen;
    }

    // canonical effective tns filters per window
    if (ics.tns_present) {
        const bool is8 = (ics.info.window_sequence == 2);
        const int tns_max = is8 ? static_cast<int>(kTnsMaxBands128[sf_idx])
                                : static_cast<int>(kTnsMaxBands1024[sf_idx]);
        const int mmm = std::min<int>(tns_max, ics.info.max_sfb);
        for (int w = 0; w < ics.info.num_windows; ++w) {
            int bottom = ics.info.num_swb;
            const int cr = ics.tns.coef_res[w];
            for (int f = 0; f < ics.tns.n_filt[w]; ++f) {
                const auto& fl = ics.tns.filt[w][f];
                const int top = bottom;
                bottom = std::max(0, top - fl.length);
                int eff_order = fl.order;
                while (eff_order > 0 && fl.raw_coef[eff_order - 1] == 0) eff_order--;
                if (eff_order <= 0) continue;

                const int sfb_lo = std::min(bottom, mmm);
                const int sfb_hi = std::min(top, mmm);
                if (sfb_hi <= sfb_lo) continue;

                bool all_zero = true;
                for (int sfb = sfb_lo; sfb < sfb_hi; ++sfb) {
                    if (!bin_guaranteed_zero_before_tns(el, ch_idx, w, sfb)) {
                        all_zero = false;
                        break;
                    }
                }
                if (all_zero) continue;

                CanonicalTnsFilter cf;
                cf.start_bin = static_cast<int>(ics.info.swb_offset[sfb_lo]);
                cf.end_bin = static_cast<int>(ics.info.swb_offset[sfb_hi]);
                cf.direction = fl.direction;
                cf.coef_res = cr;
                cf.full_idx.resize(static_cast<std::size_t>(eff_order));
                for (int i = 0; i < eff_order; ++i) {
                    cf.full_idx[static_cast<std::size_t>(i)] =
                        canonical_tns_coef_idx(fl.raw_coef[i], cr, fl.compress);
                }
                out.windows[static_cast<std::size_t>(w)].tns.push_back(std::move(cf));
            }
        }
    }
    return out;
}

std::vector<CanonicalElement> canonicalize_elements(const std::vector<Element>& elems, int sf_idx) {
    std::vector<CanonicalElement> out;
    for (const auto& el : elems) {
        if (el.kind == Element::FIL && el.fil_is_pure_padding) continue;
        CanonicalElement ce;
        ce.kind = el.kind;
        ce.tag = el.tag;
        if (el.kind == Element::FIL) {
            ce.raw_bytes = el.fil_bytes;
        } else if (el.kind == Element::DSE) {
            ce.raw_bytes = el.dse_bytes;
        } else if (el.kind == Element::SCE || el.kind == Element::LFE) {
            ce.chs.push_back(build_canonical_channel(el, 0, sf_idx));
        } else if (el.kind == Element::CPE) {
            ce.chs.push_back(build_canonical_channel(el, 0, sf_idx));
            ce.chs.push_back(build_canonical_channel(el, 1, sf_idx));
        }
        out.push_back(std::move(ce));
    }
    return out;
}

} // namespace

namespace detail {

bool roundtrip_raw_data_block(const uint8_t* data, std::size_t size, int sf_idx,
                              std::vector<uint8_t>& out) {
    BitReader br(data, size);
    std::vector<Element> elems;
    if (!parse_raw_data_block(br, elems, sf_idx)) return false;
    BitWriter bw;
    bw.buf.reserve(size);
    serialize_raw_data_block(bw, br, elems, false, true);
    out = std::move(bw.buf);
    return true;
}

bool compute_adts_crc16(const uint8_t* adts_hdr7, const uint8_t* rdb,
                        std::size_t rdb_size, int sf_idx, uint16_t& out_crc) {
    if (!adts_hdr7 || !rdb || rdb_size == 0 || sf_idx < 0 || sf_idx > 12) return false;
    BitReader br(rdb, rdb_size);
    std::vector<Element> elems;
    std::vector<CrcRegion> regions;
    if (!parse_raw_data_block(br, elems, sf_idx, &regions)) return false;

    AdtsCrc16 c;
    c.feed_bytes(adts_hdr7, 7);
    for (const auto& r : regions) {
        c.feed_region(rdb, r.start_bit, r.end_bit, r.max_bits);
    }
    out_crc = c.crc;
    return true;
}

} // namespace detail

bool verify_frame_equal(const uint8_t* a, std::size_t a_size,
                        const uint8_t* b, std::size_t b_size,
                        int sf_idx) {
    if (a_size == b_size && (a_size == 0 || std::memcmp(a, b, a_size) == 0)) return true;
    BitReader bra(a, a_size);
    BitReader brb(b, b_size);
    std::vector<Element> ea, eb;
    if (!parse_raw_data_block(bra, ea, sf_idx)) return false;
    if (!parse_raw_data_block(brb, eb, sf_idx)) return false;
    return canonicalize_elements(ea, sf_idx) == canonicalize_elements(eb, sf_idx);
}

FrameResult pack_frame(const uint8_t* raw_data_block, std::size_t size,
                       int sf_idx, const Config& cfg) {
    FrameResult res;
    if (size == 0 || sf_idx < 0 || sf_idx > 12) {
        res.data.assign(raw_data_block, raw_data_block + size);
        return res;
    }

    BitReader br(raw_data_block, size);
    std::vector<Element> elems;
    if (!parse_raw_data_block(br, elems, sf_idx)) {
        res.data.assign(raw_data_block, raw_data_block + size);
        return res;
    }
    res.parsed = true;

    for (auto& el : elems) {
        if (el.kind == Element::FIL) {
            if (el.fil_is_pure_padding) {
                if (cfg.strip_fil_padding) {
                    const int cnt = static_cast<int>(el.fil_bytes.size());
                    const int hdr_b = (cnt >= 15 || el.fil_had_escape) ? 15 : 7;
                    res.fil_saved_bits += static_cast<uint64_t>(hdr_b + cnt * 8);
                }
            } else {
                res.sbr_fil_preserved++;
            }
            continue;
        }
        if (el.kind == Element::SCE || el.kind == Element::LFE) {
            if (el.ch[0].pulse_present) continue;
            optimize_element_pre_dp(el, sf_idx, cfg, res);
            if (cfg.optimize_sections) optimize_ics_dp(el.ch[0], false, res.dp_saved_bits);
            if (cfg.optimize_global_gain) optimize_global_gain(el.ch[0], false, res.gg_saved_bits);
            if (cfg.merge_short_groups) optimize_short_group_merging(el, cfg, res);
        } else if (el.kind == Element::CPE) {
            if (el.ch[0].pulse_present || el.ch[1].pulse_present) continue;
            optimize_element_pre_dp(el, sf_idx, cfg, res);
            if (cfg.optimize_sections) {
                optimize_ics_dp(el.ch[0], el.common_window, res.dp_saved_bits);
                optimize_ics_dp(el.ch[1], el.common_window, res.dp_saved_bits,
                                el.common_window ? &el.ch[0] : nullptr);
            }
            if (cfg.optimize_global_gain) {
                optimize_global_gain(el.ch[0], el.common_window, res.gg_saved_bits);
                optimize_global_gain(el.ch[1], el.common_window, res.gg_saved_bits);
            }
            if (cfg.merge_short_groups) optimize_short_group_merging(el, cfg, res);
            if (cfg.optimize_headers) optimize_element_post_dp(el, res);
        }
    }

    BitWriter bw;
    bw.buf.reserve(size);
    serialize_raw_data_block(bw, br, elems, cfg.strip_fil_padding, false);

    if (bw.buf.size() >= size) {
        res.data.assign(raw_data_block, raw_data_block + size);
        res.verified = true;
        return res;
    }

    if (cfg.verify) {
        if (!verify_frame_equal(raw_data_block, size, bw.buf.data(), bw.buf.size(), sf_idx)) {
            // verification failed: keep original frame untouched
            res.data.assign(raw_data_block, raw_data_block + size);
            res.shrunk = false;
            res.verified = false;
            return res;
        }
        res.verified = true;
    }

    res.shrunk = true;
    res.data = std::move(bw.buf);
    return res;
}

} // namespace aacpacker
