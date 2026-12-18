# aacpacker

Lossless AAC-LC / HE-AAC bitstream repacker for ADTS (`.aac`) and ISOBMFF (`.m4a`, `.mp4`, `.m4b`, `.mov`, `.3gp`) containers, written in C++17 with zero external dependencies.

Part of the [chisel](https://github.com/Snesnopic/chisel) ecosystem.

## What it does

Without decoding to PCM or re-quantizing, `aacpacker` repacks every AAC-LC `raw_data_block` (preserving SBR/PS extension payloads in HE-AAC streams and keeping all non-AAC tracks verbatim in MP4/MOV containers):

- **CBR padding removal**: drops pure padding `ID_FIL` elements (`EXT_FILL`, `EXT_FILL_DATA`, empty fill) while preserving `EXT_SBR_DATA`, `EXT_SBR_DATA_CRC`, `EXT_DYNAMIC_RANGE`, and other extensions byte for byte.
- **Exact Huffman codebook sectioning (DP)**: dynamic programming per window group across codebooks `0..11` (and `ZERO_HCB` merging / zero-`ch0` Intensity Stereo band elimination).
- **Trailing `max_sfb` trimming**: shrinks `max_sfb` past trailing all-zero bands and trailing zero-`ch0` Intensity Stereo bands, respecting active TNS bands (`min(tns_max_bands, max_sfb)`).
- **TNS cleanup**: trims trailing zero reflection coefficients, upgrades `coef_compress` `0 -> 1` when representable, drops no-op filters over post-MS/post-IS all-zero regions.
- **`global_gain` alignment**: shifts `global_gain` to the first active spectral scalefactor (compensating `first_noise_9bit` when PNS is present).
- **Short-window group merging**: merges adjacent `EIGHT_SHORT_SEQUENCE` window groups whose scalefactors and M/S masks agree when strictly smaller.
- **Channel-pair header compaction**: merges identical `ics_info` into `common_window = 1` and collapses uniform `ms_mask` (`1 -> 0` or `2`).
- **ISOBMFF padding cleanup**: strips `free`/`skip`/`wide` boxes (including nested ones inside `moov`/`trak`/`udta`/`meta`), streams non-AAC tracks without loading them into RAM, and updates `stsz` and `stco`/`co64` offsets.
- **Built-in canonical verification**: checks post-MS/post-IS/post-TNS spectral equivalence before keeping any shrunk frame, leaving the original untouched if anything disagrees or does not shrink.

## Build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Binary: `build/bin/aacpacker`  
Static library target: `aacpacker_lib`

CMake options:
- `AACPACKER_BUILD_CLI` (default `ON` at top level, `OFF` as a subdirectory)
- `AACPACKER_BUILD_TESTS` (default `ON` at top level, `OFF` as a subdirectory)
- `AACPACKER_BUILD_FUZZER` (default `OFF`, Clang with libFuzzer)

## CLI usage

```bash
aacpacker input.m4a output.m4a          # repack to output
aacpacker input.aac                     # atomic in-place repack
aacpacker -v -t 8 input.m4a out.m4a     # verbose breakdown, 8 threads
aacpacker --verify input.m4a out.m4a    # canonical lossless check
```

Options: `-t`/`--threads <N>`, `-v`/`--verbose`, `--strip-crc`, `--no-strip-mp4-padding`, `--no-verify`, `--verify <A> <B>`, `-h`/`--help`, `--version`.

## Library usage

```cpp
#include <aacpacker.hpp>

aacpacker::Config cfg;
cfg.parallel_for = [&](std::size_t n, const std::function<void(std::size_t)>& body) {
    pool.parallel_for(n, body);
};
cfg.on_message = [&](aacpacker::MessageLevel level, std::string_view text) {
    // always invoked on the thread that called pack_file()
};

aacpacker::Stats stats;
bool ok = aacpacker::pack_file("input.m4a", "output.m4a", cfg, &stats);
```

## License

MIT
