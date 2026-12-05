/** @file StreamOne.cpp @brief 验证 XHTTP Stream-one 回显和小窗口进展。 */
#include "StreamOne.hpp"

namespace
{
    /**
     * @brief 执行双端回显并核对结果。
     * @param Payload 测试载荷。
     * @param Window 可选的客户端接收窗口大小。
     */
    auto ExpectStreamOneEcho(const std::string& Payload, std::optional<std::uint32_t> Window = {})
        -> void
    {
        auto IoContext = std::make_shared<Net::io_context>();
        auto ServerContext = std::make_shared<SSL::context>(SSL::context::tlsv13);
        LoadSelfSigned(*ServerContext);

        auto ClientContext = std::make_shared<SSL::context>(SSL::context::tlsv13);
        ClientContext->set_verify_mode(SSL::verify_none);

        auto [ClientRaw, ServerRaw] = MakeLoopbackCarriers(IoContext->get_executor());

        auto ClientSucceeded = std::make_shared<bool>(false);
        auto ServerSucceeded = std::make_shared<bool>(false);
        auto TimedOut = std::make_shared<bool>(false);
        StreamOneScenarioRequest Request{
            IoContext->get_executor(),
            EchoRequest{ClientRaw, ClientContext, Payload, ClientSucceeded, Window},
            EchoRequest{ServerRaw, ServerContext, Payload, ServerSucceeded, {}}, TimedOut};

        RunCoroutine(IoContext, RunStreamOneScenario(std::move(Request)));
        EXPECT_FALSE(*TimedOut);
        EXPECT_TRUE(*ServerSucceeded);
        EXPECT_TRUE(*ClientSucceeded);
    }
} // namespace

TEST(XhttpNgxE2E, StreamOneEcho)
{
    ExpectStreamOneEcho("xhttp-Stream-one-echo");
}

TEST(XhttpNgxE2E, StreamOneSmallPeerWindowMakesProgress)
{
    std::string Payload;
    for (const auto Chunk : {'a', 'b', 'c', 'd'})
    {
        Payload.append(1024U, Chunk);
    }
    ExpectStreamOneEcho(Payload, 1024U);
}
