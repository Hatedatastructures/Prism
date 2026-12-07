/**
 * @file InitBlock.cpp
 * @brief 验证 HTTP/3 初始化拒绝不可用的单向流。
 * @details 同时检查 QUIC 端点的单向流接口。
 */

#include <Prism/Protocols/Http/V3/Server.hpp>
#include <Prism/Protocols/Transport/Quic/Quic.hpp>

#include <cstdint>
#include <cstdio>

namespace
{
    template <typename Type>
    concept HasOpenUnidirectionalStream = requires(Type& Value) { Value.OpenUnidirectionalStream(); };
} // namespace

static_assert(HasOpenUnidirectionalStream<Prism::Quic::Server>);
static_assert(HasOpenUnidirectionalStream<Prism::Quic::Gateway>);

int main()
{
    bool OpenUniCallbackCalled = false;
    auto Http3Server = Prism::Http3::MakeServer(Prism::Http3::ServerOptions{});
    if (!Http3Server)
    {
        std::fprintf(stderr, "FAIL: cannot construct Prism HTTP3 server\n");
        return 1;
    }

    const auto Initialized = Http3Server->Init(
        [&OpenUniCallbackCalled]() -> std::int64_t
        {
            OpenUniCallbackCalled = true;
            return -1;
        });
    Http3Server->Close();
    if (Initialized || !OpenUniCallbackCalled)
    {
        std::fprintf(stderr, "FAIL: HTTP3 server accepted unavailable unidirectional streams\n");
        return 1;
    }

    std::printf("PASS: HTTP3 rejects unavailable unidirectional stream IDs\n");
    return 0;
}
