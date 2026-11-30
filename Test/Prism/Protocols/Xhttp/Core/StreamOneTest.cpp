#include "StreamOneSupport.hpp"

namespace
{
    auto ExpectStreamOneEcho(const std::string& Payload, std::optional<std::uint32_t> Window = {}) -> void
    {
        auto IoContext = std::make_shared<Net::io_context>();
        auto ServerContext = std::make_shared<SSL::context>(SSL::context::tlsv13);
        LoadSelfSigned(*ServerContext);

        auto ClientContext = std::make_shared<SSL::context>(SSL::context::tlsv13);
        ClientContext->set_verify_mode(SSL::verify_none);

        auto [A, B] = Prism::MakeMemoryPair(IoContext->get_executor());
        auto ClientRaw = std::make_shared<Prism::MemoryStream>(std::move(A));
        auto ServerRaw = std::make_shared<Prism::MemoryStream>(std::move(B));

        auto ClientSucceeded = std::make_shared<bool>(false);
        auto ServerSucceeded = std::make_shared<bool>(false);
        auto TimedOut = std::make_shared<bool>(false);
        StreamOneScenarioRequest Request{
            IoContext->get_executor(),
            EchoRequest{ClientRaw, ClientContext, Payload, ClientSucceeded, Window},
            EchoRequest{ServerRaw, ServerContext, Payload, ServerSucceeded, {}},
            TimedOut};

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
