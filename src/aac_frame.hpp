#ifndef AACPACKER_AAC_FRAME_HPP
#define AACPACKER_AAC_FRAME_HPP

#include "aacpacker.hpp"
#include <cstddef>
#include <cstdint>
#include <vector>

namespace aacpacker::detail {

bool roundtrip_raw_data_block(const uint8_t* data, std::size_t size, int sf_idx,
                              std::vector<uint8_t>& out);

bool compute_adts_crc16(const uint8_t* adts_hdr7, const uint8_t* rdb,
                        std::size_t rdb_size, int sf_idx, uint16_t& out_crc);

} // namespace aacpacker::detail

#endif // AACPACKER_AAC_FRAME_HPP
