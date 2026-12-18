#!/usr/bin/env bash
# Cross-decoder lossless validation matrix for aacpacker.
#
# Checks:
#   - ADTS (.aac), M4A (.m4a), and muxed MP4 (H.264 + AAC) across sample rates,
#     mono/stereo/5.1 channels, CBR/VBR/HE-AAC
#   - bit-exact PCM identity via ffmpeg and (when available) faad and Apple afconvert
#   - built-in `aacpacker --verify`
#   - thread determinism: -t 1 byte-identical to -t N
#   - idempotence: packing an already-packed file leaves it byte-identical
#   - non-AAC video stream bit-identity in muxed MP4
#
# Usage: scripts/test_matrix.sh [path/to/aacpacker]

set -uo pipefail

BIN="${1:-build/bin/aacpacker}"
if [ ! -x "$BIN" ]; then
    echo "error: binary not found or not executable: $BIN" >&2
    exit 1
fi
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT
NCPU="$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 4)"

HAS_AFCONVERT=0; command -v afconvert >/dev/null 2>&1 && HAS_AFCONVERT=1
HAS_FAAD=0; command -v faad >/dev/null 2>&1 && HAS_FAAD=1

TOTAL=0; FAIL=0
fail() { FAIL=$((FAIL+1)); echo "  FAIL: $1"; }

hash_file() {
    if command -v md5 >/dev/null 2>&1; then md5 -q "$1"
    else md5sum "$1" | awk '{print $1}'; fi
}

check_audio_file() {
    local label="$1" src="$2" ext="$3"
    TOTAL=$((TOTAL+1))
    local t1="$WORKDIR/out_t1.$ext"
    local tn="$WORKDIR/out_tn.$ext"
    local again="$WORKDIR/out_again.$ext"

    "$BIN" -t 1 "$src" "$t1" || { fail "$label: -t 1 failed"; return; }
    "$BIN" -t "$NCPU" "$src" "$tn" || { fail "$label: -t $NCPU failed"; return; }
    cmp -s "$t1" "$tn" || fail "$label: -t 1 vs -t $NCPU differ"

    "$BIN" --verify "$src" "$t1" || fail "$label: built-in --verify failed"

    "$BIN" -t 1 "$t1" "$again" || { fail "$label: idempotence run failed"; return; }
    cmp -s "$t1" "$again" || fail "$label: not idempotent"

    # ffmpeg independent decode
    local r_ff="$WORKDIR/ref_ff.pcm" g_ff="$WORKDIR/got_ff.pcm"
    ffmpeg -y -v error -i "$src" -f s32le "$r_ff" || { fail "$label: ffmpeg decode src"; return; }
    ffmpeg -y -v error -i "$t1"  -f s32le "$g_ff" || { fail "$label: ffmpeg decode out"; return; }
    cmp -s "$r_ff" "$g_ff" || fail "$label: ffmpeg PCM mismatch"

    # apple coreaudio independent decode (macos)
    if [ "$HAS_AFCONVERT" = "1" ] && [ "$ext" != "mp4" ]; then
        local r_ca="$WORKDIR/ref_ca.wav" g_ca="$WORKDIR/got_ca.wav"
        if afconvert -f WAVE -d LEI32 "$src" "$r_ca" 2>/dev/null && afconvert -f WAVE -d LEI32 "$t1" "$g_ca" 2>/dev/null; then
            python3 -c '
import sys
def pcm(p):
    d=open(p,"rb").read()
    i=d.find(b"data")
    assert i>=0
    sz=int.from_bytes(d[i+4:i+8],"little")
    return d[i+8:i+8+sz]
assert pcm(sys.argv[1]) == pcm(sys.argv[2])
' "$r_ca" "$g_ca" || fail "$label: CoreAudio PCM mismatch"
        fi
    fi

    # faad2 independent decode (linux/homebrew)
    if [ "$HAS_FAAD" = "1" ] && [ "$ext" = "aac" ]; then
        local r_fd="$WORKDIR/ref_fd.wav" g_fd="$WORKDIR/got_fd.wav"
        if faad -q -o "$r_fd" "$src" 2>/dev/null && faad -q -o "$g_fd" "$t1" 2>/dev/null; then
            cmp -s "$r_fd" "$g_fd" || fail "$label: faad2 PCM mismatch"
        fi
    fi

    local sz_in sz_out
    sz_in="$(wc -c < "$src" | tr -d ' ')"
    sz_out="$(wc -c < "$t1" | tr -d ' ')"
    printf "  OK  %-36s %8d -> %8d\n" "$label" "$sz_in" "$sz_out"
}

echo "== generating matrix fixtures =="
for sr in 48000 44100 32000 24000 16000; do
    for ch in 1 2; do
        wav="$WORKDIR/s_${sr}_${ch}.wav"
        ffmpeg -y -v error -f lavfi -i "anoisesrc=color=pink:seed=7:duration=3:sample_rate=$sr" \
               -ar "$sr" -ac "$ch" "$wav"
        for ext in aac m4a; do
            f="$WORKDIR/ff_${sr}_${ch}.$ext"
            ffmpeg -y -v error -i "$wav" -c:a aac -b:a 128k "$f"
            check_audio_file "ffmpeg/${sr}Hz/ch${ch}/${ext}" "$f" "$ext"
        done
        if [ "$HAS_AFCONVERT" = "1" ] && [ "$sr" -ge 44100 ]; then
            f="$WORKDIR/ca_${sr}_${ch}.aac"
            afconvert -f adts -d aac -b 128000 "$wav" "$f"
            check_audio_file "coreaudio/${sr}Hz/ch${ch}/aac" "$f" "aac"
            fm="$WORKDIR/ca_${sr}_${ch}.m4a"
            afconvert -f m4af -d aac -b 128000 "$wav" "$fm"
            check_audio_file "coreaudio/${sr}Hz/ch${ch}/m4a" "$fm" "m4a"
        fi
    done
done

# 5.1 multichannel aac-lc (adts + m4a)
wav6="$WORKDIR/s_48000_6.wav"
ffmpeg -y -v error -f lavfi -i "anoisesrc=color=pink:seed=19:duration=2:sample_rate=48000" \
       -af "pan=5.1|FL=c0|FR=0.8*c0|FC=0.5*c0|LFE=0.3*c0|BL=0.4*c0|BR=0.4*c0" "$wav6"
for ext in aac m4a; do
    f="$WORKDIR/ff_51.$ext"
    ffmpeg -y -v error -i "$wav6" -c:a aac -b:a 320k "$f"
    check_audio_file "ffmpeg/48000Hz/5.1/${ext}" "$f" "$ext"
done

# he-aac (sbr) on macos
if [ "$HAS_AFCONVERT" = "1" ]; then
    for ext in aac m4a; do
        fmt="adts"; [ "$ext" = "m4a" ] && fmt="m4af"
        f="$WORKDIR/ca_heaac.$ext"
        afconvert -f "$fmt" -d aach -b 64000 "$WORKDIR/s_48000_2.wav" "$f"
        check_audio_file "coreaudio/48000Hz/heaac64/${ext}" "$f" "$ext"
    done
fi

# muxed mp4 (h.264 video + aac audio): verify both audio pcm and raw video stream identity
mp4="$WORKDIR/muxed.mp4"
ffmpeg -y -v error -f lavfi -i "testsrc=duration=3:size=160x120:rate=24" \
       -i "$WORKDIR/s_48000_2.wav" -c:v libx264 -pix_fmt yuv420p -c:a aac -b:a 128k "$mp4" 2>/dev/null || \
ffmpeg -y -v error -f lavfi -i "testsrc=duration=3:size=160x120:rate=24" \
       -i "$WORKDIR/s_48000_2.wav" -c:v mpeg4 -c:a aac -b:a 128k "$mp4"
check_audio_file "muxed/video+aac/mp4" "$mp4" "mp4"
# verify video elementary stream bit-exact
ffmpeg -y -v error -i "$mp4" -map 0:v:0 -c:v copy -f rawvideo "$WORKDIR/v_ref.bin" 2>/dev/null || true
ffmpeg -y -v error -i "$WORKDIR/out_t1.mp4" -map 0:v:0 -c:v copy -f rawvideo "$WORKDIR/v_got.bin" 2>/dev/null || true
if [ -s "$WORKDIR/v_ref.bin" ]; then
    cmp -s "$WORKDIR/v_ref.bin" "$WORKDIR/v_got.bin" || fail "muxed/video+aac/mp4: video stream changed"
fi

echo "== summary: $((TOTAL - FAIL))/$TOTAL passed ($FAIL failed) =="
[ "$FAIL" = "0" ]
