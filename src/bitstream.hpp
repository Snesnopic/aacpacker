#ifndef AACPACKER_BITSTREAM_HPP
#define AACPACKER_BITSTREAM_HPP

#include "tables.hpp"
#include <cstddef>
#include <cstdint>
#include <vector>

namespace aacpacker::detail {

struct HuffTrie {
    struct Node {
        int child[2] = {-1, -1};
        int sym = -1;
    };
    std::vector<Node> nodes;

    template <typename CodeT>
    void build(const CodeT* codes, const uint8_t* bits, int count) {
        nodes.clear();
        nodes.emplace_back();
        for (int s = 0; s < count; ++s) {
            int cur = 0;
            const uint32_t code = static_cast<uint32_t>(codes[s]);
            const int len = static_cast<int>(bits[s]);
            for (int i = len - 1; i >= 0; --i) {
                const int b = static_cast<int>((code >> static_cast<unsigned>(i)) & 1u);
                if (nodes[static_cast<std::size_t>(cur)].child[b] < 0) {
                    nodes[static_cast<std::size_t>(cur)].child[b] = static_cast<int>(nodes.size());
                    nodes.emplace_back();
                }
                cur = nodes[static_cast<std::size_t>(cur)].child[b];
            }
            nodes[static_cast<std::size_t>(cur)].sym = s;
        }
    }
};

struct HuffTables {
    HuffTrie sf_trie;
    HuffTrie spec_trie[12];

    HuffTables() {
        sf_trie.build(tables::ff_aac_scalefactor_code, tables::ff_aac_scalefactor_bits, 121);
        for (int cb = 1; cb <= 11; ++cb) {
            spec_trie[cb].build(tables::ff_aac_spectral_codes[cb - 1],
                                tables::ff_aac_spectral_bits[cb - 1],
                                tables::ff_aac_spectral_sizes[cb - 1]);
        }
    }
};

inline const HuffTables& huff_tables() {
    static const HuffTables kTables;
    return kTables;
}

class BitReader {
public:
    const uint8_t* data = nullptr;
    std::size_t total_bits = 0;
    std::size_t pos = 0;
    bool error = false;

    BitReader(const uint8_t* d, std::size_t byte_len)
        : data(d), total_bits(byte_len * 8u) {}

    uint32_t read(int n) {
        if (n < 0 || pos + static_cast<std::size_t>(n) > total_bits) {
            error = true;
            return 0;
        }
        uint32_t v = 0;
        for (int i = 0; i < n; ++i) {
            const std::size_t p = pos++;
            const uint32_t bit = (static_cast<uint32_t>(data[p >> 3u]) >> (7u - (p & 7u))) & 1u;
            v = (v << 1u) | bit;
        }
        return v;
    }

    uint32_t read1() {
        if (pos >= total_bits) {
            error = true;
            return 0;
        }
        const std::size_t p = pos++;
        return (static_cast<uint32_t>(data[p >> 3u]) >> (7u - (p & 7u))) & 1u;
    }

    int decode_huff(const HuffTrie& t) {
        int cur = 0;
        while (t.nodes[static_cast<std::size_t>(cur)].sym < 0) {
            if (pos >= total_bits) {
                error = true;
                return -1;
            }
            const std::size_t p = pos++;
            const int b = static_cast<int>((static_cast<uint32_t>(data[p >> 3u]) >> (7u - (p & 7u))) & 1u);
            cur = t.nodes[static_cast<std::size_t>(cur)].child[b];
            if (cur < 0) {
                error = true;
                return -1;
            }
        }
        return t.nodes[static_cast<std::size_t>(cur)].sym;
    }

    void align_byte() {
        const std::size_t r = pos & 7u;
        if (r != 0) pos += 8u - r;
    }
};

class BitWriter {
public:
    std::vector<uint8_t> buf;
    std::size_t bit_pos = 0;

    void write1(uint32_t bit) {
        const std::size_t byte_idx = bit_pos >> 3u;
        if (byte_idx >= buf.size()) buf.push_back(0);
        if (bit & 1u) buf[byte_idx] |= static_cast<uint8_t>(1u << (7u - (bit_pos & 7u)));
        ++bit_pos;
    }

    void write(uint32_t v, int n) {
        for (int i = n - 1; i >= 0; --i) {
            write1((v >> static_cast<unsigned>(i)) & 1u);
        }
    }

    void write_slice(const BitReader& src, std::size_t start_bit, std::size_t num_bits) {
        for (std::size_t i = 0; i < num_bits; ++i) {
            const std::size_t p = start_bit + i;
            const uint32_t b = (static_cast<uint32_t>(src.data[p >> 3u]) >> (7u - (p & 7u))) & 1u;
            write1(b);
        }
    }

    void align_byte() {
        while (bit_pos & 7u) write1(0);
    }
};

inline uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint32_t>(p[0]) << 8u) | static_cast<uint32_t>(p[1]));
}

inline uint32_t read_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24u) |
           (static_cast<uint32_t>(p[1]) << 16u) |
           (static_cast<uint32_t>(p[2]) << 8u) |
           static_cast<uint32_t>(p[3]);
}

inline uint64_t read_be64(const uint8_t* p) {
    return (static_cast<uint64_t>(read_be32(p)) << 32u) | static_cast<uint64_t>(read_be32(p + 4));
}

inline void write_be32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24u) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16u) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8u) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

inline void write_be64(uint8_t* p, uint64_t v) {
    write_be32(p, static_cast<uint32_t>(v >> 32u));
    write_be32(p + 4, static_cast<uint32_t>(v & 0xFFFFFFFFu));
}

} // namespace aacpacker::detail

#endif // AACPACKER_BITSTREAM_HPP
