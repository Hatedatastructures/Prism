/** @file PairTest.cpp @brief TUIC 客户端与服务端数据报往返测试。 */
#include <Prism/Protocols/Tuic/Support/PairHelp.hpp>

namespace
{
    TEST(TuicClientServer, UdpDatagramRoundtrip)
    {
        Net::io_context IoContext;
        auto Streams = MakeTuicLoopbackStreams(IoContext.get_executor());
        RunCoroutine(
            IoContext,
            RunUdpDatagramScenario(TuicDatagramScenarioRequest{
                IoContext, std::move(Streams)}));
    }

} // namespace
