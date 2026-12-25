#include "aacpacker.hpp"
#include "adts.hpp"
#include "isobmff.hpp"
#include "messages.hpp"

namespace aacpacker {

ContainerFormat detect_format(const std::filesystem::path& path) {
    if (detail::is_isobmff_file(path)) return ContainerFormat::isobmff;
    if (detail::is_adts_file(path)) return ContainerFormat::adts;
    return ContainerFormat::unknown;
}

bool pack_file(const std::filesystem::path& input,
               const std::filesystem::path& output,
               const Config& cfg,
               Stats* out_stats) {
    detail::Messages msg(cfg.on_message, cfg.verbose);
    const ContainerFormat fmt = detect_format(input);
    bool ok = false;
    if (fmt == ContainerFormat::isobmff) {
        ok = detail::pack_isobmff_file(input, output, cfg, msg, out_stats);
    } else if (fmt == ContainerFormat::adts) {
        ok = detail::pack_adts_file(input, output, cfg, msg, out_stats);
    } else {
        msg.report(MessageLevel::warning, "unrecognized AAC/ISOBMFF format: " + input.u8string());
        ok = false;
    }
    msg.flush();
    return ok;
}

bool verify_equal(const std::filesystem::path& a,
                  const std::filesystem::path& b,
                  const Config& cfg) {
    detail::Messages msg(cfg.on_message, cfg.verbose);
    const ContainerFormat fa = detect_format(a);
    const ContainerFormat fb = detect_format(b);
    bool ok = false;
    if (fa != fb || fa == ContainerFormat::unknown) {
        ok = false;
    } else if (fa == ContainerFormat::isobmff) {
        ok = detail::verify_isobmff_equal(a, b, cfg, msg);
    } else if (fa == ContainerFormat::adts) {
        ok = detail::verify_adts_equal(a, b, cfg, msg);
    }
    msg.flush();
    return ok;
}

bool verify_equal(const std::filesystem::path& a,
                  const std::filesystem::path& b,
                  MessageSink on_message) {
    Config cfg;
    cfg.on_message = std::move(on_message);
    return verify_equal(a, b, cfg);
}

} // namespace aacpacker
