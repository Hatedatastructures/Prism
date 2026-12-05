/**
 * @file RecordTest.cpp
 * @brief 按功能拆分的 GoogleTest 行为契约。
 */

#include "TlsHelp.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <system_error>
#include <vector>

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Runtime/Recognition/ProbeBuf.hpp>
#include <Prism/Runtime/Recognition/RawProbe.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace
{

    /** @brief 保存 TLS 回放用例的输入与读取观察结果。 */
    struct RawIngressReplayScenario final
    {
        /** @brief 提供脚本化输入的载体。 */
        std::shared_ptr<ScriptedTransport> Transport;
        /** @brief 接收回放数据的缓冲。 */
        std::vector<std::byte> Prefix;
        /** @brief 入站探测结果。 */
        rec::RawIngressProbeResult Result{};
        /** @brief 首次回放读取结果。 */
        Prism::IoResult PrefixResult{};
        /** @brief 后续读取结果。 */
        Prism::IoResult FollowingResult{};
        /** @brief 探测结束时底层读取请求数。 */
        std::size_t ReadsAfterProbe{};
        /** @brief 探测是否返回回放载体。 */
        bool HasReplay{};
    };

    /**
     * @brief 执行入站探测并按顺序读取回放数据和终态。
     * @param Scenario 输入和观察结果，须保持至协程结束。
     * @return 探测完成；有回放载体时等待两次读取完成。
     */
    auto RunRawIngressReplayScenario(RawIngressReplayScenario& Scenario)
        -> Net::awaitable<void>
    {
        Scenario.Result = co_await rec::RawProbe::Run(
            rec::RawIngressProbeRequest{std::static_pointer_cast<Prism::IoCarrier>(Scenario.Transport),
                                        std::chrono::milliseconds::zero(), MakeTlsReassemblyBytePool()});
        Scenario.ReadsAfterProbe = Scenario.Transport->ReadRequests().size();
        Scenario.HasReplay = static_cast<bool>(Scenario.Result.Transport);
        if (Scenario.HasReplay)
        {
            Scenario.PrefixResult = co_await Scenario.Result.Transport->ReadSome(Scenario.Prefix);
            Scenario.FollowingResult = co_await Scenario.Result.Transport->ReadSome(Scenario.Prefix);
        }
    }

    /**
     * @brief 不完整记录头测试中借用的输入和读取结果。
     * @details 所有引用须保持至协程结束。
     */
    struct IncompleteHeaderReplay final
    {
        /** @brief 提供脚本化输入的载体句柄。 */
        const std::shared_ptr<ScriptedTransport>& Transport;
        /** @brief 接收入站探测结果。 */
        rec::RawIngressProbeResult& Result;
        /** @brief 接收回放前缀的缓冲。 */
        std::array<std::byte, 3>& Replayed;
        /** @brief 接收后续读取的缓冲。 */
        std::array<std::byte, 1>& Following;
        /** @brief 接收回放前缀的读取结果。 */
        Prism::IoResult& ReplayedResult;
        /** @brief 接收后续读取结果。 */
        Prism::IoResult& FollowingResult;
    };

    /**
     * @brief 探测入站载体，并在可回放时顺序读取两次。
     * @param Request 按值接收的借用对象集合。
     * @return 探测完成；有回放载体时等待两次读取完成。
     */
    [[nodiscard]] auto ProbeIncompleteHeader(IncompleteHeaderReplay Request)
        -> Net::awaitable<void>
    {
        Request.Result = co_await rec::RawProbe::Run(
            rec::RawIngressProbeRequest{std::static_pointer_cast<Prism::IoCarrier>(Request.Transport),
                                        std::chrono::milliseconds::zero(), MakeTlsReassemblyBytePool()});
        if (Request.Result.Transport)
        {
            Request.ReplayedResult = co_await Request.Result.Transport->ReadSome(Request.Replayed);
            Request.FollowingResult = co_await Request.Result.Transport->ReadSome(Request.Following);
        }
    }

} // namespace

TEST(TlsReassemblyTest, ReadsFiveByteHeaderAcrossFragments)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Handshake = MakeClientHello("fragment.example", {"h2"}, false);
    const auto Record = MakeRecord(0x16, Handshake);
    for (const auto Byte : Record)
    {
        Transport->Push({static_cast<std::byte>(Byte)});
    }
    rec::ProbeBuf Buffer(64 * 1024, MakeTlsReassemblyBytePool());
    ReadOutcome Outcome;

    ReadHello(ReadHelloRequest{Io, Transport, Buffer, Outcome});

    EXPECT_EQ(Outcome.Error, Prism::Error::None);
    EXPECT_EQ(Outcome.Features.ServerName, "fragment.example");
    EXPECT_GE(Transport->ReadRequests().size(), 5U);
    EXPECT_EQ(Buffer.Size(), Record.size());
}

TEST(TlsReassemblyTest, RawIngressProbeClassifiesCleartextAndReplaysFirstByte)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const std::vector<std::uint8_t> Wire{'G', 'E', 'T', ' '};
    Transport->Push(AsBytes(Wire));
    rec::RawIngressProbeResult Result;
    std::vector<std::byte> Replayed(Wire.size());
    std::size_t ReplayedBytes = 0;

    RunCoro(Io,
            [&]() -> Net::awaitable<void>
            {
                Result = co_await rec::RawProbe::Run(rec::RawIngressProbeRequest{
                    std::static_pointer_cast<Prism::IoCarrier>(Transport), std::chrono::milliseconds::zero(),
                    MakeTlsReassemblyBytePool()});
                ReplayedBytes = co_await ReadAll(Result.Transport, Replayed);
            });

    EXPECT_EQ(Result.Kind, rec::RawIngressKind::Cleartext);
    EXPECT_EQ(Result.Code, Prism::Fault::Code::Success);
    EXPECT_EQ(ReplayedBytes, Wire.size());
    EXPECT_EQ(Replayed, AsBytes(Wire));
}

TEST(TlsReassemblyTest, RawIngressProbeReplaysCleartextWhoseFirstByteMatchesTlsMarker)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Reset = std::make_error_code(std::errc::connection_reset);
    Transport->Push(AsBytes({0x16}));
    Transport->Push(AsBytes({0xA7}));
    Transport->Push(AsBytes({0x2D, 0x31, 0x99, 0x04}), Reset);
    rec::RawIngressProbeResult Result;
    std::array<std::byte, 2> Prefix{};
    std::array<std::byte, 4> Tail{};
    Prism::IoResult PrefixResult{};
    Prism::IoResult TailResult{};

    RunCoro(Io,
            [&]() -> Net::awaitable<void>
            {
                Result = co_await rec::RawProbe::Run(rec::RawIngressProbeRequest{
                    std::static_pointer_cast<Prism::IoCarrier>(Transport), std::chrono::milliseconds::zero(),
                    MakeTlsReassemblyBytePool()});
                PrefixResult = co_await Result.Transport->ReadSome(Prefix);
                TailResult = co_await Result.Transport->ReadSome(Tail);
            });

    EXPECT_EQ(Result.Kind, rec::RawIngressKind::Cleartext);
    EXPECT_EQ(Result.Code, Prism::Fault::Code::Success);
    EXPECT_EQ(PrefixResult.Bytes, Prefix.size());
    EXPECT_EQ(Prefix, (std::array<std::byte, 2>{std::byte{0x16}, std::byte{0xA7}}));
    EXPECT_EQ(TailResult.Bytes, Tail.size());
    EXPECT_EQ(Tail,
              (std::array<std::byte, 4>{std::byte{0x2D}, std::byte{0x31}, std::byte{0x99}, std::byte{0x04}}));
    EXPECT_EQ(TailResult.Failure.Native, Reset);
}

TEST(TlsReassemblyTest, RawIngressProbeReplaysCleartextWithInvalidTlsRecordLength)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Reset = std::make_error_code(std::errc::connection_reset);
    Transport->Push(AsBytes({0x16}));
    Transport->Push(AsBytes({0x03}));
    Transport->Push(AsBytes({0x03}));
    Transport->Push(AsBytes({0xFF}));
    Transport->Push(AsBytes({0xFF, 0xA1}), Reset);
    rec::RawIngressProbeResult Result;
    std::array<std::byte, 5> Header{};
    std::array<std::byte, 1> Tail{};
    Prism::IoResult HeaderResult{};
    Prism::IoResult TailResult{};

    RunCoro(Io,
            [&]() -> Net::awaitable<void>
            {
                Result = co_await rec::RawProbe::Run(rec::RawIngressProbeRequest{
                    std::static_pointer_cast<Prism::IoCarrier>(Transport), std::chrono::milliseconds::zero(),
                    MakeTlsReassemblyBytePool()});
                HeaderResult = co_await Result.Transport->ReadSome(Header);
                TailResult = co_await Result.Transport->ReadSome(Tail);
            });

    EXPECT_EQ(Result.Kind, rec::RawIngressKind::Cleartext);
    EXPECT_EQ(Result.Code, Prism::Fault::Code::Success);
    EXPECT_EQ(HeaderResult.Bytes, Header.size());
    EXPECT_EQ(Header,
              (std::array<std::byte, 5>{std::byte{0x16}, std::byte{0x03}, std::byte{0x03}, std::byte{0xFF},
                                        std::byte{0xFF}}));
    EXPECT_EQ(TailResult.Bytes, Tail.size());
    EXPECT_EQ(Tail[0], std::byte{0xA1});
    EXPECT_EQ(TailResult.Failure.Native, Reset);
}

TEST(TlsReassemblyTest, RawIngressProbeRejectsIncompleteTlsRecordHeaderAfterReset)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const std::vector<std::uint8_t> Prefix{0x16, 0x03, 0x03};
    const auto Reset = std::make_error_code(std::errc::connection_reset);
    Transport->Push(AsBytes(Prefix));
    Transport->Push({}, Reset);
    rec::RawIngressProbeResult Result;
    std::array<std::byte, 3> Replayed{};
    std::array<std::byte, 1> Following{};
    Prism::IoResult ReplayedResult{};
    Prism::IoResult FollowingResult{};

    RunCoro(Io,
            [&]
            {
                return ProbeIncompleteHeader(
                    {Transport, Result, Replayed, Following, ReplayedResult, FollowingResult});
            });

    EXPECT_EQ(Result.Kind, rec::RawIngressKind::Rejected);
    EXPECT_NE(Result.Code, Prism::Fault::Code::Success);
    EXPECT_NE(Result.Transport, nullptr);
    EXPECT_EQ(ReplayedResult.Bytes, Replayed.size());
    EXPECT_EQ(Replayed, (std::array<std::byte, 3>{std::byte{0x16}, std::byte{0x03}, std::byte{0x03}}));
    EXPECT_EQ(FollowingResult.Bytes, 0U);
    EXPECT_EQ(FollowingResult.Failure.Native, Reset);
}

TEST(TlsReassemblyTest, RawIngressProbeReplaysCleartextPrefixBeforeTerminal)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const std::vector<std::uint8_t> Wire{'G'};
    const auto Reset = std::make_error_code(std::errc::connection_reset);
    Transport->Push(AsBytes(Wire), Reset);
    rec::RawIngressProbeResult Result;
    Prism::IoResult PrefixResult;
    Prism::IoResult FollowingResult;
    std::array<std::byte, 1> Prefix{};
    std::array<std::byte, 1> Following{};
    std::size_t ReadCallsAfterProbe = 0;

    RunCoro(Io,
            [&]() -> Net::awaitable<void>
            {
                Result = co_await rec::RawProbe::Run(rec::RawIngressProbeRequest{
                    std::static_pointer_cast<Prism::IoCarrier>(Transport), std::chrono::milliseconds::zero(),
                    MakeTlsReassemblyBytePool()});
                ReadCallsAfterProbe = Transport->ReadRequests().size();
                PrefixResult = co_await Result.Transport->ReadSome(Prefix);
                FollowingResult = co_await Result.Transport->ReadSome(Following);
            });

    EXPECT_EQ(Result.Kind, rec::RawIngressKind::Cleartext);
    EXPECT_EQ(PrefixResult.Bytes, 1U);
    EXPECT_EQ(Prefix[0], static_cast<std::byte>('G'));
    EXPECT_EQ(PrefixResult.Failure.Code, Prism::Fault::Code::ConnectionReset);
    EXPECT_EQ(PrefixResult.Failure.Native, Reset);
    EXPECT_EQ(FollowingResult.Bytes, 0U);
    EXPECT_EQ(FollowingResult.Failure.Code, Prism::Fault::Code::ConnectionReset);
    EXPECT_EQ(FollowingResult.Failure.Native, Reset);
    EXPECT_EQ(Transport->ReadRequests().size(), ReadCallsAfterProbe);
}

TEST(TlsReassemblyTest, RawIngressParsesCompleteHelloBeforeEofAndReplaysTerminal)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Handshake = MakeClientHello("probe.example", {"h2"}, false);
    const auto Wire = Concatenate(MakeRecordSequence(Handshake, {Handshake.size()}));
    const auto Eof = Prism::Fault::MakeErrorCode(Prism::Fault::Code::Eof);
    Transport->Push(AsBytes(Wire), Eof);
    RawIngressReplayScenario Scenario{Transport, std::vector<std::byte>(Wire.size())};
    RunCoro(Io, [&Scenario] { return RunRawIngressReplayScenario(Scenario); });

    const auto& Result = Scenario.Result;
    const auto& PrefixResult = Scenario.PrefixResult;
    const auto& FollowingResult = Scenario.FollowingResult;
    const auto ReadsAfterProbe = Scenario.ReadsAfterProbe;
    const auto HasReplay = Scenario.HasReplay;
    const auto& Prefix = Scenario.Prefix;

    ASSERT_TRUE(HasReplay);
    const auto Expected = AsBytes(Wire);
    EXPECT_EQ(Result.Kind, rec::RawIngressKind::Tls);
    EXPECT_EQ(Result.Code, Prism::Fault::Code::Success);
    EXPECT_EQ(Result.ClientHello.ServerName, "probe.example");
    EXPECT_EQ(PrefixResult.Bytes, Expected.size());
    EXPECT_TRUE(std::equal(Expected.begin(), Expected.end(), Prefix.begin()));
    EXPECT_EQ(PrefixResult.Failure.Code, Prism::Fault::Code::Eof);
    EXPECT_EQ(PrefixResult.Failure.Native, Eof);
    EXPECT_EQ(FollowingResult.Bytes, 0U);
    EXPECT_EQ(FollowingResult.Failure.Code, Prism::Fault::Code::Eof);
    EXPECT_EQ(FollowingResult.Failure.Native, Eof);
    EXPECT_EQ(Transport->ReadRequests().size(), ReadsAfterProbe);
}

TEST(TlsReassemblyTest, RawIngressReplaysPartialHelloBeforeReset)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Handshake = MakeClientHello("probe.example", {"h2"}, false);
    const auto Wire = Concatenate(MakeRecordSequence(Handshake, {Handshake.size()}));
    const std::vector<std::uint8_t> Partial(
        Wire.begin(), Wire.begin() + static_cast<std::ptrdiff_t>(rec::TlsRecordHeaderSize + 2U));
    const auto Reset = std::make_error_code(std::errc::connection_reset);
    Transport->Push(AsBytes(Partial), Reset);
    RawIngressReplayScenario Scenario{Transport, std::vector<std::byte>(Partial.size())};
    RunCoro(Io, [&Scenario] { return RunRawIngressReplayScenario(Scenario); });

    const auto& Result = Scenario.Result;
    const auto& PrefixResult = Scenario.PrefixResult;
    const auto& FollowingResult = Scenario.FollowingResult;
    const auto ReadsAfterProbe = Scenario.ReadsAfterProbe;
    const auto HasReplay = Scenario.HasReplay;
    const auto& Prefix = Scenario.Prefix;

    ASSERT_TRUE(HasReplay);
    const auto Expected = AsBytes(Partial);
    EXPECT_EQ(Result.Kind, rec::RawIngressKind::Rejected);
    EXPECT_EQ(Result.Code, Prism::Fault::Code::IoError);
    EXPECT_EQ(Result.ProtocolError, Prism::Error::IoError);
    EXPECT_EQ(PrefixResult.Bytes, Expected.size());
    EXPECT_TRUE(std::equal(Expected.begin(), Expected.end(), Prefix.begin()));
    EXPECT_EQ(PrefixResult.Failure.Code, Prism::Fault::Code::ConnectionReset);
    EXPECT_EQ(PrefixResult.Failure.Native, Reset);
    EXPECT_EQ(FollowingResult.Bytes, 0U);
    EXPECT_EQ(FollowingResult.Failure.Code, Prism::Fault::Code::ConnectionReset);
    EXPECT_EQ(FollowingResult.Failure.Native, Reset);
    EXPECT_EQ(Transport->ReadRequests().size(), ReadsAfterProbe);
}

TEST(TlsReassemblyTest, RawIngressProbeReassemblesHelloAndReplaysResidual)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Handshake = MakeClientHello("probe.example", {"h2", "http/1.1"}, false);
    auto Wire = Concatenate(MakeRecordSequence(Handshake, {1, 2, 4, 7}));
    const std::array<std::uint8_t, 4> Residual{0x17, 0x03, 0x03, 0x00};
    Wire.insert(Wire.end(), Residual.begin(), Residual.end());
    for (const auto Byte : Wire)
    {
        Transport->Push({static_cast<std::byte>(Byte)});
    }
    rec::RawIngressProbeResult Result;
    std::vector<std::byte> Replayed(Wire.size());
    std::size_t ReplayedBytes = 0;

    RunCoro(Io,
            [&]() -> Net::awaitable<void>
            {
                Result = co_await rec::RawProbe::Run(
                    rec::RawIngressProbeRequest{std::static_pointer_cast<Prism::IoCarrier>(Transport),
                                                std::chrono::seconds(1), MakeTlsReassemblyBytePool()});
                ReplayedBytes = co_await ReadAll(Result.Transport, Replayed);
            });

    EXPECT_EQ(Result.Kind, rec::RawIngressKind::Tls);
    EXPECT_EQ(Result.Code, Prism::Fault::Code::Success);
    EXPECT_EQ(Result.ClientHello.ServerName, "probe.example");
    EXPECT_EQ(Result.ClientHello.AlpnProtocols, (std::vector<std::string>{"h2", "http/1.1"}));
    EXPECT_EQ(ReplayedBytes, Wire.size());
    EXPECT_EQ(Replayed, AsBytes(Wire));
}

TEST(TlsReassemblyTest, RawIngressProbeRejectsMalformedTlsInsteadOfDowngrading)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Malformed = AsBytes(MakeRecord(0x16, MakeHandshake(0x02, {0x00})));
    Transport->Push(Malformed);
    rec::RawIngressProbeResult Result;

    RunCoro(Io,
            [&]() -> Net::awaitable<void>
            {
                Result = co_await rec::RawProbe::Run(rec::RawIngressProbeRequest{
                    std::static_pointer_cast<Prism::IoCarrier>(Transport), std::chrono::milliseconds::zero(),
                    MakeTlsReassemblyBytePool()});
            });

    EXPECT_EQ(Result.Kind, rec::RawIngressKind::Rejected);
    EXPECT_EQ(Result.Code, Prism::Fault::Code::BadMessage);
}

TEST(TlsReassemblyTest, RawIngressProbeTimesOutSilentClientHello)
{
    Net::io_context Io;
    auto Transport = std::make_shared<Prism::MockTrans>(Io.get_executor());
    rec::RawIngressProbeResult Result;

    RunCoro(Io,
            [&]() -> Net::awaitable<void>
            {
                Result = co_await rec::RawProbe::Run(
                    rec::RawIngressProbeRequest{std::static_pointer_cast<Prism::IoCarrier>(Transport),
                                                std::chrono::milliseconds(10), MakeTlsReassemblyBytePool()});
            });

    EXPECT_EQ(Result.Kind, rec::RawIngressKind::Rejected);
    EXPECT_EQ(Result.Code, Prism::Fault::Code::Timeout);
}

TEST(TlsReassemblyTest, ReassemblesClientHelloAcrossTwoRecords)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Handshake = MakeClientHello("two.example", {"h2", "http/1.1"}, true);
    const auto Records = MakeRecordSequence(Handshake, {4});
    for (const auto& Record : Records)
    {
        Transport->Push(AsBytes(Record));
    }
    rec::ProbeBuf Buffer(64 * 1024, MakeTlsReassemblyBytePool());
    ReadOutcome Outcome;

    ReadHello(ReadHelloRequest{Io, Transport, Buffer, Outcome});

    EXPECT_EQ(Outcome.Error, Prism::Error::None);
    EXPECT_EQ(Outcome.Features.ServerName, "two.example");
    EXPECT_EQ(Outcome.Features.RawMessage, Handshake);
    EXPECT_EQ(Outcome.Features.RawRecord, Concatenate(Records));
    EXPECT_EQ(Outcome.Features.AlpnProtocols, (std::vector<std::string>{"h2", "http/1.1"}));
}

TEST(TlsReassemblyTest, ReassemblesHandshakeHeaderAndBodyAcrossThreeRecords)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Handshake = MakeClientHello("three.example", {"h3"}, false);
    const auto Records = MakeRecordSequence(Handshake, {1, 2});
    for (const auto& Record : Records)
    {
        Transport->Push(AsBytes(Record));
    }
    rec::ProbeBuf Buffer(64 * 1024, MakeTlsReassemblyBytePool());
    ReadOutcome Outcome;

    ReadHello(ReadHelloRequest{Io, Transport, Buffer, Outcome});

    EXPECT_EQ(Outcome.Error, Prism::Error::None);
    EXPECT_EQ(Outcome.Features.ServerName, "three.example");
    EXPECT_EQ(Outcome.Features.RawMessage, Handshake);
    EXPECT_EQ(Outcome.Features.RawRecord, Concatenate(Records));
}

TEST(TlsReassemblyTest, StopsAtClientHelloAndPreservesSameRecordHandshakeTail)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Handshake = MakeClientHello("tail.example", {"h2"}, false);
    const auto TailHandshake = MakeHandshake(0x02, {0xAA, 0xBB});
    std::vector<std::uint8_t> Payload = Handshake;
    Payload.insert(Payload.end(), TailHandshake.begin(), TailHandshake.end());
    const auto Record = MakeRecord(0x16, Payload);
    const std::vector<std::uint8_t> Following{0x17, 0x03, 0x03, 0x00, 0x01, 0x7F};
    auto Combined = Record;
    Combined.insert(Combined.end(), Following.begin(), Following.end());
    Transport->Push(AsBytes(Combined));
    rec::ProbeBuf Buffer(64 * 1024, MakeTlsReassemblyBytePool());
    ReadOutcome Outcome;

    ReadHello(ReadHelloRequest{Io, Transport, Buffer, Outcome});

    EXPECT_EQ(Outcome.Error, Prism::Error::None);
    EXPECT_EQ(Outcome.Features.RawMessage, Handshake);
    EXPECT_EQ(Buffer.Size(), rec::TlsRecordHeaderSize + Handshake.size());
    EXPECT_EQ(Transport->RemainingBytes(), TailHandshake.size() + Following.size());
    const auto ExpectedTail = AsBytes(TailHandshake);
    const auto ExpectedFollowing = AsBytes(Following);
    std::vector<std::byte> Expected;
    Expected.reserve(TailHandshake.size() + Following.size());
    Expected.insert(Expected.end(), ExpectedTail.begin(), ExpectedTail.end());
    Expected.insert(Expected.end(), ExpectedFollowing.begin(), ExpectedFollowing.end());
    std::vector<std::byte> Remainder(Expected.size());
    Prism::IoResult ReadResult{};
    Io.restart();
    RunCoro(Io, [&]() -> Net::awaitable<void> { ReadResult = co_await Transport->ReadSome(Remainder); });
    EXPECT_FALSE(ReadResult.Failure.Failed());
    EXPECT_EQ(ReadResult.Bytes, Expected.size());
    EXPECT_EQ(Remainder, Expected);
}

TEST(TlsReassemblyTest, ParsesUnknownExtensionWithoutLosingAlpnOrder)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Handshake = MakeClientHello("unknown.example", {"acme", "h2", "http/1.1"}, true);
    const auto Record = MakeRecord(0x16, Handshake);
    Transport->Push(AsBytes(Record));
    rec::ProbeBuf Buffer(64 * 1024, MakeTlsReassemblyBytePool());
    ReadOutcome Outcome;

    ReadHello(ReadHelloRequest{Io, Transport, Buffer, Outcome});

    EXPECT_EQ(Outcome.Error, Prism::Error::None);
    EXPECT_TRUE(Outcome.Features.HasAlpn);
    EXPECT_EQ(Outcome.Features.AlpnProtocols, (std::vector<std::string>{"acme", "h2", "http/1.1"}));
}

TEST(TlsReassemblyTest, ExtractsX25519FromHybridOnlyKeyShare)
{
    const auto ExpectedKey = MakeTestX25519Key(0x40);
    const auto HybridShare = MakeHybridKeyShare(ExpectedKey);
    const auto Handshake = MakeClientHelloWithKeyShares("hybrid.example", {{0x11EC, HybridShare}});
    const auto Record = MakeRecord(0x16, Handshake);

    const auto [Error, Features] = rec::ParseClientHello(Record);

    EXPECT_EQ(Error, Prism::Error::None);
    EXPECT_TRUE(Features.HasX25519);
    EXPECT_TRUE(Features.HasX25519MLKEM768);
    EXPECT_EQ(Features.X25519Key, ExpectedKey);
    EXPECT_EQ(Features.KeyShareGroups, (std::vector<std::uint16_t>{0x11EC}));
}

TEST(TlsReassemblyTest, PreservesDirectX25519KeyShare)
{
    const auto ExpectedKey = MakeTestX25519Key(0x20);
    const std::vector<std::uint8_t> DirectShare(ExpectedKey.begin(), ExpectedKey.end());
    const auto Handshake = MakeClientHelloWithKeyShares("direct.example", {{0x001D, DirectShare}});
    const auto Record = MakeRecord(0x16, Handshake);

    const auto [Error, Features] = rec::ParseClientHello(Record);

    EXPECT_EQ(Error, Prism::Error::None);
    EXPECT_TRUE(Features.HasX25519);
    EXPECT_FALSE(Features.HasX25519MLKEM768);
    EXPECT_EQ(Features.X25519Key, ExpectedKey);
    EXPECT_EQ(Features.KeyShareGroups, (std::vector<std::uint16_t>{0x001D}));
}

TEST(TlsReassemblyTest, PreservesKeyShareOrderAndPrefersDirectX25519)
{
    const auto DirectKey = MakeTestX25519Key(0x60);
    const auto HybridKey = MakeTestX25519Key(0xA0);
    const std::vector<std::uint8_t> DirectShare(DirectKey.begin(), DirectKey.end());
    const auto HybridShare = MakeHybridKeyShare(HybridKey);
    const std::vector<std::uint16_t> UnknownGroup{0xFEA5};
    const std::vector<std::uint8_t> UnknownShare{0x01, 0x02, 0x03};
    const std::vector<std::vector<TestKeyShare>> ShareOrders{
        {{0xFEA5, UnknownShare}, {0x11EC, HybridShare}, {0x001D, DirectShare}},
        {{0x001D, DirectShare}, {0xFEA5, UnknownShare}, {0x11EC, HybridShare}}};
    const std::vector<std::vector<std::uint16_t>> ExpectedOrders{{UnknownGroup[0], 0x11EC, 0x001D},
                                                                 {0x001D, UnknownGroup[0], 0x11EC}};

    for (std::size_t Index = 0; Index < ShareOrders.size(); ++Index)
    {
        const auto Handshake = MakeClientHelloWithKeyShares("ordered.example", ShareOrders[Index]);
        const auto Record = MakeRecord(0x16, Handshake);
        const auto [Error, Features] = rec::ParseClientHello(Record);

        EXPECT_EQ(Error, Prism::Error::None);
        EXPECT_EQ(Features.KeyShareGroups, ExpectedOrders[Index]);
        EXPECT_TRUE(Features.HasX25519MLKEM768);
        EXPECT_TRUE(Features.HasX25519);
        EXPECT_EQ(Features.X25519Key, DirectKey);
    }
}

TEST(TlsReassemblyTest, RejectsMalformedHybridKeyShareLengthForX25519)
{
    const std::vector<std::uint8_t> MalformedHybridShare(1215, 0xA5);
    const auto Handshake =
        MakeClientHelloWithKeyShares("malformed-hybrid.example", {{0x11EC, MalformedHybridShare}});
    const auto Record = MakeRecord(0x16, Handshake);

    const auto [Error, Features] = rec::ParseClientHello(Record);

    EXPECT_EQ(Error, Prism::Error::None);
    EXPECT_TRUE(Features.HasX25519MLKEM768);
    EXPECT_FALSE(Features.HasX25519);
    EXPECT_EQ(Features.KeyShareGroups, (std::vector<std::uint16_t>{0x11EC}));
    EXPECT_EQ(Features.X25519Key, (std::array<std::uint8_t, 32>{}));
}

TEST(TlsReassemblyTest, KeepsUnknownKeyShareGroupsWithoutX25519Classification)
{
    const std::vector<TestKeyShare> Shares{{0xFEA5, {0x01, 0x02, 0x03}}};
    const auto Handshake = MakeClientHelloWithKeyShares("unknown-group.example", Shares);
    const auto Record = MakeRecord(0x16, Handshake);

    const auto [Error, Features] = rec::ParseClientHello(Record);

    EXPECT_EQ(Error, Prism::Error::None);
    EXPECT_EQ(Features.KeyShareGroups, (std::vector<std::uint16_t>{0xFEA5}));
    EXPECT_FALSE(Features.HasX25519);
    EXPECT_FALSE(Features.HasX25519MLKEM768);
}

TEST(TlsReassemblyTest, AcceptsClientHelloWithoutSni)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Handshake = MakeClientHello({}, {"h2"}, false);
    const auto Record = MakeRecord(0x16, Handshake);
    Transport->Push(AsBytes(Record));
    rec::ProbeBuf Buffer(64 * 1024, MakeTlsReassemblyBytePool());
    ReadOutcome Outcome;

    ReadHello(ReadHelloRequest{Io, Transport, Buffer, Outcome});

    EXPECT_EQ(Outcome.Error, Prism::Error::None);
    EXPECT_TRUE(Outcome.Features.ServerName.empty());
    EXPECT_EQ(Outcome.Features.AlpnProtocols, (std::vector<std::string>{"h2"}));
}

TEST(TlsReassemblyTest, RejectsClientHelloWithOversizedSessionId)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Handshake = MakeClientHello(ClientHelloOptions{"oversized.example", {"h2"}, false, 33});
    const auto Record = MakeRecord(0x16, Handshake);
    Transport->Push(AsBytes(Record));
    rec::ProbeBuf Buffer(64 * 1024, MakeTlsReassemblyBytePool());
    ReadOutcome Outcome;

    ReadHello(ReadHelloRequest{Io, Transport, Buffer, Outcome});

    EXPECT_EQ(Outcome.Error, Prism::Error::BadMessage);
}

TEST(TlsReassemblyTest, RejectsDuplicateClientHelloExtension)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Handshake = MakeClientHello(ClientHelloOptions{"duplicate.example", {"h2"}, false, 0, true});
    const auto Record = MakeRecord(0x16, Handshake);
    Transport->Push(AsBytes(Record));
    rec::ProbeBuf Buffer(64 * 1024, MakeTlsReassemblyBytePool());
    ReadOutcome Outcome;

    ReadHello(ReadHelloRequest{Io, Transport, Buffer, Outcome});

    EXPECT_EQ(Outcome.Error, Prism::Error::BadMessage);
}

TEST(TlsReassemblyTest, DetectsEncryptedClientHelloExtension)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Handshake =
        MakeClientHello(ClientHelloOptions{"outer.example", {"h2"}, false, 0, false, true});
    const auto Record = MakeRecord(0x16, Handshake);
    Transport->Push(AsBytes(Record));
    rec::ProbeBuf Buffer(64 * 1024, MakeTlsReassemblyBytePool());
    ReadOutcome Outcome;

    ReadHello(ReadHelloRequest{Io, Transport, Buffer, Outcome});

    EXPECT_EQ(Outcome.Error, Prism::Error::None);
    EXPECT_TRUE(Outcome.Features.HasEch);
    EXPECT_EQ(Outcome.Features.ServerName, "outer.example");
}

TEST(TlsReassemblyTest, RejectsOversizedRecordBeforeReadingPayload)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->Push(AsBytes({0x16, 0x03, 0x03, 0x40, 0x01}));
    rec::ProbeBuf Buffer(64 * 1024, MakeTlsReassemblyBytePool());
    ReadOutcome Outcome;

    ReadHello(ReadHelloRequest{Io, Transport, Buffer, Outcome});

    EXPECT_EQ(Outcome.Error, Prism::Error::BadLength);
    EXPECT_EQ(Transport->ReadRequests().size(), 1U);
}

TEST(TlsReassemblyTest, RejectsClientHelloAbove64KiB)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const std::vector<std::uint8_t> Header{0x01, 0x01, 0x00, 0x00};
    Transport->Push(AsBytes(MakeRecord(0x16, Header)));
    rec::ProbeBuf Buffer(64 * 1024, MakeTlsReassemblyBytePool());
    ReadOutcome Outcome;

    ReadHello(ReadHelloRequest{Io, Transport, Buffer, Outcome});

    EXPECT_EQ(Outcome.Error, Prism::Error::BadLength);
}

TEST(TlsReassemblyTest, ReturnsExplicitEofForShortRecordHeader)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->Push(AsBytes({0x16, 0x03}));
    rec::ProbeBuf Buffer(64 * 1024, MakeTlsReassemblyBytePool());
    ReadOutcome Outcome;

    ReadHello(ReadHelloRequest{Io, Transport, Buffer, Outcome});

    EXPECT_EQ(Outcome.Error, Prism::Error::UnexpectedEof);
}

TEST(TlsReassemblyTest, ParseClientHelloKeepsBadMessageForTruncatedInput)
{
    const std::vector<std::uint8_t> Truncated{0x16, 0x03};
    const auto [Error, Features] = rec::ParseClientHello(Truncated);
    (void)Features;

    EXPECT_EQ(Error, Prism::Error::BadMessage);
}

TEST(TlsReassemblyTest, ReturnsIoErrorAfterPartialReadWithError)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    Transport->Push(AsBytes({0x16, 0x03}), std::make_error_code(std::errc::connection_reset));
    rec::ProbeBuf Buffer(64 * 1024, MakeTlsReassemblyBytePool());
    ReadOutcome Outcome;

    ReadHello(ReadHelloRequest{Io, Transport, Buffer, Outcome});

    EXPECT_EQ(Outcome.Error, Prism::Error::IoError);
}

TEST(TlsReassemblyTest, RawIngressRejectsTlsWhenReplayPoolIsExhausted)
{
    Net::io_context Io;
    auto Pool = std::make_shared<Prism::Memory::BytePool>(
        Prism::Memory::BytePoolOptions{64U * 1024U, 1U});
    {
        auto Held = Pool->TryAcquire(1U);
        ASSERT_TRUE(Held);
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        const auto Hello = MakeClientHello("probe.example", {"h2"}, false);
        const auto Wire = Concatenate(MakeRecordSequence(Hello, {Hello.size()}));
        Transport->Push(AsBytes(Wire));
        rec::RawIngressProbeResult Result;

        RunCoro(Io, [&]() -> Net::awaitable<void>
                {
                    Result = co_await rec::RawProbe::Run(
                        {Transport, std::chrono::milliseconds::zero(), Pool});
                });

        EXPECT_EQ(Result.Kind, rec::RawIngressKind::Rejected);
        EXPECT_EQ(Result.Code, Prism::Fault::Code::ResourceUnavailable);
        EXPECT_EQ(Result.Transport, Transport);
        Io.restart();
        RunCoro(Io, [&]() -> Net::awaitable<void>
                {
                    const auto Closed = Transport->Close();
                    const auto Drained = co_await Transport->Activity()->Drain();
                    EXPECT_TRUE(Closed);
                    EXPECT_TRUE(Drained);
                });
        EXPECT_EQ(Transport->Closes(), 1U);
    }
    EXPECT_EQ(Pool->UsedBytes(), 0U);
}
