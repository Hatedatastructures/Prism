/**
 * @file RecEnd.cpp
 * @brief Shadowtls 完整记录先交付且同读终态保持粘性的回归测试。
 */

#include <Prism/Contracts/Io/Result.hpp>
#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Transport/ShadowTls.hpp>
#include <Prism/Protocols/Transport/ShadowTls/Session.hpp>
#include <Prism/Protocols/Transport/ShadowTls/Wire/Hello.hpp>
#include <Prism/Protocols/Transport/ShadowTls/Wire/Wire.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include "../../../../Network/Transport/Layer/LeaseProbe.hpp"
#include "RecFake.hpp"

namespace
{
    /** @brief 保存一次读取的字节、内容和结果。 */
    struct ReadObservation final
    {
        std::size_t Bytes{0};
        std::string Data;
        Prism::Fault::Failure Failure{};
    };

    /** @brief 保存 ClientHello 握手、后续读取和排空观察。 */
    struct ClientHelloOutcome final
    {
        bool HandshakeSucceeded{false};
        std::vector<std::uint8_t> ClientHello;
        Shadowtls::Failure FirstHandshakeFailure{};
        Shadowtls::Failure StickyHandshakeFailure{};
        ReadObservation FirstRead;
        ReadObservation SecondRead;
        bool CloseSucceeded{false};
        bool ConnDrainSucceeded{false};
        bool InnerDrainSucceeded{false};
    };

    /** @brief 持有握手测试载体和连接，并借用协程结束前有效的结果。 */
    struct ClientHelloRequest final
    {
        std::shared_ptr<RecFake> Inner;
        std::shared_ptr<Detail::ShadowTlsSession<>> Connection;
        ClientHelloOutcome* Outcome;
    };

    /** @brief 提供握手输入字节与终态，借用结果至协程结束。 */
    struct ClientHelloInput final
    {
        std::vector<std::uint8_t> Wire;
        Prism::Fault::Failure Terminal;
        ClientHelloOutcome* Outcome;
    };

    /** @brief 保存服务端记录解析、失败和关闭排空结果。 */
    struct ServerRecordOutcome final
    {
        bool RecordSucceeded{false};
        bool ServerHelloParsed{false};
        std::vector<std::uint8_t> Record;
        std::vector<std::uint8_t> ServerRandom;
        Shadowtls::Failure FirstFailure{};
        Shadowtls::Failure StickyFailure{};
        bool CloseSucceeded{false};
        bool InnerDrainSucceeded{false};
    };

    /** @brief 持有服务端记录输入载体，借用结果至协程结束。 */
    struct ServerRecordRequest final
    {
        std::shared_ptr<RecFake> Inner;
        ServerRecordOutcome* Outcome;
    };

    [[nodiscard]] auto ToBytes(std::span<const std::uint8_t> Input)
        -> std::vector<std::byte>
    {
        const auto View = std::as_bytes(Input);
        return std::vector<std::byte>(View.begin(), View.end());
    }

    [[nodiscard]] auto MakeClientHelloRecord()
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Hello(75, 0);
        Hello[0] = 0x03;
        Hello[1] = 0x03;
        for (std::size_t Index = 0; Index < Shadowtls::TlsRndSize; ++Index)
        {
            Hello[2 + Index] = static_cast<std::uint8_t>(0x60 + Index);
        }
        Hello[34] = Shadowtls::TlsSessionIdSz;
        Hello[67] = 0;
        Hello[68] = 2;
        Hello[69] = 0x13;
        Hello[70] = 0x01;
        Hello[71] = 1;
        Hello[72] = 0;
        Hello[73] = 0;
        Hello[74] = 0;

        std::vector<std::uint8_t> Record(Shadowtls::TlsHdrsize + 4 + Hello.size(), 0);
        Record[0] = 0x16;
        Record[1] = 0x03;
        Record[2] = 0x03;
        const auto BodyLength = static_cast<std::uint16_t>(4 + Hello.size());
        Record[3] = static_cast<std::uint8_t>(BodyLength >> 8);
        Record[4] = static_cast<std::uint8_t>(BodyLength);
        Record[5] = Shadowtls::HsTypeClienthello;
        Record[7] = static_cast<std::uint8_t>(Hello.size() >> 8);
        Record[8] = static_cast<std::uint8_t>(Hello.size());
        std::copy(Hello.begin(), Hello.end(), Record.begin() + 9);
        std::span<std::uint8_t, Shadowtls::TlsSessionIdSz> SessionId(
            Record.data() + Shadowtls::TlsHdrsize + Shadowtls::SessionIdStart, Shadowtls::TlsSessionIdSz);
        EXPECT_EQ(Detail::GenerateSessionId(Detail::SessionIdInput{"pw",
                      std::span<const std::uint8_t>(Record).subspan(5), SessionId}),
            Prism::Error::None);
        return Record;
    }

    [[nodiscard]] auto MakeServerHelloRecord()
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Hello(78, 0);
        Hello[0] = 0x03;
        Hello[1] = 0x03;
        for (std::size_t Index = 0; Index < Shadowtls::TlsRndSize; ++Index)
        {
            Hello[2 + Index] = static_cast<std::uint8_t>(0x80 + Index);
        }
        Hello[34] = Shadowtls::TlsSessionIdSz;
        Hello[67] = 0x13;
        Hello[68] = 0x01;
        Hello[69] = 0;
        Hello[70] = 0;
        Hello[71] = 6;
        Hello[72] = 0;
        Hello[73] = 43;
        Hello[74] = 0;
        Hello[75] = 2;
        Hello[76] = 3;
        Hello[77] = 4;

        std::vector<std::uint8_t> Record(Shadowtls::TlsHdrsize + 4 + Hello.size(), 0);
        Record[0] = 0x16;
        Record[1] = 0x03;
        Record[2] = 0x03;
        const auto BodyLength = static_cast<std::uint16_t>(4 + Hello.size());
        Record[3] = static_cast<std::uint8_t>(BodyLength >> 8);
        Record[4] = static_cast<std::uint8_t>(BodyLength);
        Record[5] = 2;
        Record[7] = static_cast<std::uint8_t>(Hello.size() >> 8);
        Record[8] = static_cast<std::uint8_t>(Hello.size());
        std::copy(Hello.begin(), Hello.end(), Record.begin() + 9);
        return Record;
    }

    /**
     * @brief 保存读取结果，并在报告长度有效时复制内容。
     * @param[out] Observation 接收本次读取观察。
     * @param Result 读取交付的字节数和结果。
     * @param Buffer 读取使用的缓冲视图。
     */
    auto CaptureRead(ReadObservation& Observation, const Prism::IoResult& Result,
        std::span<const std::byte> Buffer)
        -> void
    {
        Observation.Bytes = Result.Bytes;
        Observation.Failure = Result.Failure;
        if (Result.Bytes <= Buffer.size())
        {
            Observation.Data.assign(reinterpret_cast<const char*>(Buffer.data()), Result.Bytes);
        }
    }

    [[nodiscard]] auto MakeClientHelloRequest(Net::io_context& Context, ClientHelloInput Input)
        -> ClientHelloRequest
    {
        auto Inner = std::make_shared<RecFake>(Context.get_executor(), ToBytes(Input.Wire), Input.Terminal);
        auto Connection = std::make_shared<Detail::ShadowTlsSession<>>(Inner, "pw");
        return {std::move(Inner), std::move(Connection), Input.Outcome};
    }

    auto RunClientHello(ClientHelloRequest Request)
        -> Net::awaitable<void>
    {
        auto Handshake = co_await Request.Connection->ReadStandardHandshake();
        Request.Outcome->HandshakeSucceeded = static_cast<bool>(Handshake);
        if (Handshake)
        {
            Request.Outcome->ClientHello = Request.Connection->TakeClientHelloWire();
            std::array<std::byte, 32> Buffer{};
            auto Read = co_await Request.Connection->ReadSome(Buffer);
            CaptureRead(Request.Outcome->FirstRead, Read, Buffer);
            Read = co_await Request.Connection->ReadSome(Buffer);
            CaptureRead(Request.Outcome->SecondRead, Read, Buffer);
        }
        else
        {
            Request.Outcome->FirstHandshakeFailure = Handshake.error();
            auto Sticky = co_await Request.Connection->ReadStandardHandshake();
            if (!Sticky)
                Request.Outcome->StickyHandshakeFailure = Sticky.error();
        }

        const auto Closed = Request.Connection->Close();
        Request.Outcome->CloseSucceeded = static_cast<bool>(Closed);
        const auto ConnectionDrain = co_await Request.Connection->Activity()->Drain();
        Request.Outcome->ConnDrainSucceeded = static_cast<bool>(ConnectionDrain);
        const auto InnerDrain = co_await Request.Inner->Activity()->Drain();
        Request.Outcome->InnerDrainSucceeded = static_cast<bool>(InnerDrain);
    }

    auto RunServerRecord(ServerRecordRequest Request)
        -> Net::awaitable<void>
    {
        std::optional<Shadowtls::Failure> PendingTerminal;
        auto First = co_await Detail::Io::ReadRecord(Request.Inner, PendingTerminal);
        Request.Outcome->RecordSucceeded = static_cast<bool>(First);
        if (First)
        {
            Request.Outcome->Record = std::move(*First);
            Shadowtls::Detail::ServerHelloRecord Parsed;
            Request.Outcome->ServerHelloParsed =
                Detail::ParseServerHelloRecord(Request.Outcome->Record, Parsed) == Prism::Error::None;
            if (Request.Outcome->ServerHelloParsed)
            {
                Request.Outcome->ServerRandom.assign(Parsed.Random.begin(), Parsed.Random.end());
            }
        }
        else
        {
            Request.Outcome->FirstFailure = First.error();
        }

        auto Sticky = co_await Detail::Io::ReadRecord(Request.Inner, PendingTerminal);
        if (!Sticky)
            Request.Outcome->StickyFailure = Sticky.error();
        const auto Closed = Request.Inner->Close();
        Request.Outcome->CloseSucceeded = static_cast<bool>(Closed);
        const auto InnerDrain = co_await Request.Inner->Activity()->Drain();
        Request.Outcome->InnerDrainSucceeded = static_cast<bool>(InnerDrain);
    }

    auto RunTerminalScenario(Net::io_context& Context, Net::awaitable<void> Operation)
        -> void
    {
        std::exception_ptr Exception;
        Net::co_spawn(Context, std::move(Operation),
            [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        Context.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    auto ExpectFault(const Prism::Fault::Failure& Actual, const Prism::Fault::Failure& Expected)
        -> void
    {
        EXPECT_EQ(Actual.Code, Expected.Code);
        EXPECT_EQ(Actual.Native, Expected.Native);
    }

    auto ExpectFailure(const Shadowtls::Failure& Actual, const Shadowtls::Failure& Expected)
        -> void
    {
        EXPECT_EQ(Actual.Code, Expected.Code);
        EXPECT_EQ(Actual.Native, Expected.Native);
        EXPECT_EQ(Actual.Bytes, Expected.Bytes);
    }

    /** @brief 汇总握手、记录保护、多次读取和关闭排空结果。 */
    struct ProtectedReadOutcome final
    {
        bool HandshakeSucceeded{false};
        bool ProtectionSucceeded{false};
        std::array<ReadObservation, 6> Reads;
        bool CloseSucceeded{false};
        bool ConnDrainSucceeded{false};
        bool InnerDrainSucceeded{false};
    };

    /** @brief 持有受保护读取的载体和连接，借用结果至协程结束。 */
    struct ProtectedReadRequest final
    {
        std::shared_ptr<RecFake> Inner;
        std::shared_ptr<Detail::ShadowTlsSession<>> Connection;
        ProtectedReadOutcome* Outcome;
    };

    auto RunProtectedReads(ProtectedReadRequest Request)
        -> Net::awaitable<void>
    {
        const auto Handshake = co_await Request.Connection->ReadStandardHandshake();
        Request.Outcome->HandshakeSucceeded = static_cast<bool>(Handshake);
        if (Handshake)
        {
            const std::array<std::uint8_t, Shadowtls::TlsRndSize> ServerRandom{0x42};
            const auto Enabled = Request.Connection->EnableRecordProtection(ServerRandom,
                {Shadowtls::TagServer, Shadowtls::TagClient});
            Request.Outcome->ProtectionSucceeded = static_cast<bool>(Enabled);
            if (Enabled)
            {
                std::array<std::byte, 3> Buffer{};
                for (auto& Observation : Request.Outcome->Reads)
                {
                    const auto Result = co_await Request.Connection->ReadSome(Buffer);
                    CaptureRead(Observation, Result, Buffer);
                }
            }
        }
        const auto Closed = Request.Connection->Close();
        Request.Outcome->CloseSucceeded = static_cast<bool>(Closed);
        const auto ConnectionDrain = co_await Request.Connection->Activity()->Drain();
        Request.Outcome->ConnDrainSucceeded = static_cast<bool>(ConnectionDrain);
        const auto InnerDrain = co_await Request.Inner->Activity()->Drain();
        Request.Outcome->InnerDrainSucceeded = static_cast<bool>(InnerDrain);
    }

    /** @brief 携带记录保护移交和读取场景的执行状态。 */
    struct HandoverReadRequest final
    {
        ProtectedReadRequest Read;
        Detail::RecordProtectionHandover Handover;
    };

    auto RunHandoverReads(HandoverReadRequest Request)
        -> Net::awaitable<void>
    {
        const auto Handshake = co_await Request.Read.Connection->ReadStandardHandshake();
        Request.Read.Outcome->HandshakeSucceeded = static_cast<bool>(Handshake);
        if (Handshake)
        {
            const auto Adopted = Request.Read.Connection->AdoptRecordProtection(std::move(Request.Handover));
            Request.Read.Outcome->ProtectionSucceeded = static_cast<bool>(Adopted);
            if (Adopted)
            {
                std::array<std::byte, 3> Buffer{};
                for (auto& Observation : Request.Read.Outcome->Reads)
                {
                    const auto Result = co_await Request.Read.Connection->ReadSome(Buffer);
                    CaptureRead(Observation, Result, Buffer);
                }
            }
        }
        EXPECT_TRUE(Request.Read.Connection->Close());
        EXPECT_TRUE(co_await Request.Read.Connection->Activity()->Drain());
        EXPECT_TRUE(co_await Request.Read.Inner->Activity()->Drain());
    }

    auto RunBorrowedRelay(std::shared_ptr<Detail::ShadowTlsSession<>> Connection,
        std::shared_ptr<Prism::Testing::RelayLeaseProbeCarrier> Inner)
        -> Net::awaitable<void>
    {
        const std::array<std::uint8_t, Shadowtls::TlsRndSize> Random{0x42};
        const auto Handshake = co_await Connection->WriteHandshake(Random, Random);
        EXPECT_TRUE(Handshake);
        if (Handshake)
        {
            const auto Enabled =
                Connection->EnableRecordProtection(Random, {Shadowtls::TagServer, Shadowtls::TagClient});
            EXPECT_TRUE(Enabled);
            if (Enabled)
            {
                auto Lease = Connection->AcquireRelayStream();
                EXPECT_TRUE(Lease);
                if (Lease)
                {
                    EXPECT_TRUE(Inner->State->Borrowed);
                    EXPECT_FALSE(Connection->AcquireRelayStream());
                    EXPECT_TRUE(co_await Lease->ShutdownWrite());
                    EXPECT_EQ(Inner->State->Shutdowns, 1U);
                    EXPECT_EQ(Inner->State->FacadeShutdowns, 0U);
                    Lease.reset();
                    EXPECT_FALSE(Inner->State->Borrowed);
                    EXPECT_EQ(Inner->State->Released, 1U);
                    auto Again = Connection->AcquireRelayStream();
                    EXPECT_TRUE(Again);
                    if (Again)
                    {
                        std::array<std::byte, 1> Buffer{};
                        const auto Read = co_await Again->ReadSome(Buffer);
                        EXPECT_EQ(Read.Bytes, 0U);
                        EXPECT_EQ(Read.Failure.Code, Prism::Fault::Code::Eof);
                    }
                    Again.reset();
                    EXPECT_EQ(Inner->State->Released, 2U);
                }
            }
        }
        EXPECT_TRUE(Connection->Close());
        EXPECT_TRUE(co_await Connection->Activity()->Drain());
        EXPECT_TRUE(co_await Inner->Activity()->Drain());
    }
} // namespace

TEST(ShadowtlsRecordTerminal, RelayShutdownUsesAndReturnsBorrowedCarrier)
{
    Net::io_context Context;
    auto Inner = std::make_shared<Prism::Testing::RelayLeaseProbeCarrier>(Context.get_executor());
    auto Connection = std::make_shared<Detail::ShadowTlsSession<>>(Inner, "pw");
    RunTerminalScenario(Context, RunBorrowedRelay(Connection, Inner));
}

TEST(ShadowtlsRecordTerminal, BatchedRecordsPrecedeSameReadEofWithSmallBuffers)
{
    Net::io_context Context;
    auto Wire = MakeClientHelloRecord();
    const std::array<std::uint8_t, Shadowtls::TlsRndSize> ServerRandom{0x42};
    Detail::RecProtect Encoder({"pw", ServerRandom, Shadowtls::TagClient});
    ASSERT_TRUE(Encoder.IsValid());
    const std::array<std::array<std::uint8_t, 5>, 2> Payloads{
        {{'h', 'e', 'l', 'l', 'o'}, {'w', 'o', 'r', 'l', 'd'}}};
    for (const auto& Payload : Payloads)
    {
        std::vector<std::uint8_t> Record;
        ASSERT_EQ(Encoder.Encode(Payload, Record), Prism::Error::None);
        Wire.insert(Wire.end(), Record.begin(), Record.end());
    }
    const Prism::Fault::Failure Eof{Prism::Fault::Code::Eof};
    auto Inner = std::make_shared<RecFake>(Context.get_executor(), ToBytes(Wire), Eof);
    auto Connection = std::make_shared<Detail::ShadowTlsSession<>>(Inner, "pw");
    ProtectedReadOutcome Outcome;
    RunTerminalScenario(Context, RunProtectedReads({Inner, Connection, &Outcome}));

    ASSERT_TRUE(Outcome.HandshakeSucceeded);
    ASSERT_TRUE(Outcome.ProtectionSucceeded);
    const std::array<std::string, 4> Expected{"hel", "lo", "wor", "ld"};
    for (std::size_t Index = 0; Index < Expected.size(); ++Index)
    {
        EXPECT_EQ(Outcome.Reads[Index].Data, Expected[Index]);
        EXPECT_TRUE(Outcome.Reads[Index].Failure.Succeeded());
    }
    ExpectFault(Outcome.Reads[4].Failure, Eof);
    ExpectFault(Outcome.Reads[5].Failure, Eof);
    EXPECT_EQ(Inner->ReadCount(), 3U);
    EXPECT_TRUE(Outcome.CloseSucceeded);
    EXPECT_TRUE(Outcome.ConnDrainSucceeded);
    EXPECT_TRUE(Outcome.InnerDrainSucceeded);
}

TEST(ShadowtlsRecordTerminal, PartialApplicationRecordPreservesResetWithoutReread)
{
    Net::io_context Context;
    auto Wire = MakeClientHelloRecord();
    const std::array<std::uint8_t, Shadowtls::TlsRndSize> ServerRandom{0x42};
    Detail::RecProtect Encoder({"pw", ServerRandom, Shadowtls::TagClient});
    ASSERT_TRUE(Encoder.IsValid());
    const std::array<std::uint8_t, 5> Payload{'h', 'e', 'l', 'l', 'o'};
    std::vector<std::uint8_t> Record;
    ASSERT_EQ(Encoder.Encode(Payload, Record), Prism::Error::None);
    ASSERT_GT(Record.size(), 1U);
    Record.pop_back();
    Wire.insert(Wire.end(), Record.begin(), Record.end());
    const Prism::Fault::Failure Reset{Prism::Fault::Code::IoError,
        std::make_error_code(std::errc::connection_reset)};
    auto Inner = std::make_shared<RecFake>(Context.get_executor(), ToBytes(Wire), Reset);
    auto Connection = std::make_shared<Detail::ShadowTlsSession<>>(Inner, "pw");
    ProtectedReadOutcome Outcome;
    RunTerminalScenario(Context, RunProtectedReads({Inner, Connection, &Outcome}));

    ASSERT_TRUE(Outcome.HandshakeSucceeded);
    ASSERT_TRUE(Outcome.ProtectionSucceeded);
    for (const auto& Observation : Outcome.Reads)
    {
        EXPECT_EQ(Observation.Bytes, 0U);
        ExpectFault(Observation.Failure, Reset);
    }
    EXPECT_EQ(Inner->ReadCount(), 3U);
    EXPECT_TRUE(Outcome.CloseSucceeded);
    EXPECT_TRUE(Outcome.ConnDrainSucceeded);
    EXPECT_TRUE(Outcome.InnerDrainSucceeded);
}

TEST(ShadowtlsRecordTerminal, ClientHelloRecordPrecedesSameReadEof)
{
    Net::io_context Context;
    const auto Wire = MakeClientHelloRecord();
    ClientHelloOutcome Outcome;
    const Prism::Fault::Failure Eof{Prism::Fault::Code::Eof};
    const auto Request = MakeClientHelloRequest(Context, ClientHelloInput{Wire, Eof, &Outcome});
    const auto Inner = Request.Inner;

    RunTerminalScenario(Context, RunClientHello(Request));

    EXPECT_TRUE(Outcome.HandshakeSucceeded);
    EXPECT_EQ(Outcome.ClientHello, Wire);
    ExpectFault(Outcome.FirstRead.Failure, Eof);
    ExpectFault(Outcome.SecondRead.Failure, Eof);
    EXPECT_EQ(Inner->ReadCount(), 2U);
    EXPECT_EQ(Inner->CloseCount(), 1U);
    EXPECT_TRUE(Outcome.CloseSucceeded);
    EXPECT_TRUE(Outcome.ConnDrainSucceeded);
    EXPECT_TRUE(Outcome.InnerDrainSucceeded);
}

TEST(ShadowtlsRecordTerminal, ClientHelloRecordPrecedesSameReadNativeReset)
{
    Net::io_context Context;
    const auto Wire = MakeClientHelloRecord();
    ClientHelloOutcome Outcome;
    const Prism::Fault::Failure Reset{Prism::Fault::Code::IoError,
        std::make_error_code(std::errc::connection_reset)};
    const auto Request = MakeClientHelloRequest(Context, ClientHelloInput{Wire, Reset, &Outcome});
    const auto Inner = Request.Inner;

    RunTerminalScenario(Context, RunClientHello(Request));

    EXPECT_TRUE(Outcome.HandshakeSucceeded);
    EXPECT_EQ(Outcome.ClientHello, Wire);
    ExpectFault(Outcome.FirstRead.Failure, Reset);
    ExpectFault(Outcome.SecondRead.Failure, Reset);
    EXPECT_EQ(Inner->ReadCount(), 2U);
    EXPECT_EQ(Inner->CloseCount(), 1U);
    EXPECT_TRUE(Outcome.CloseSucceeded);
    EXPECT_TRUE(Outcome.ConnDrainSucceeded);
    EXPECT_TRUE(Outcome.InnerDrainSucceeded);
}

TEST(ShadowtlsRecordTerminal, PartialClientHelloKeepsNativeFailureSticky)
{
    Net::io_context Context;
    auto Wire = MakeClientHelloRecord();
    ASSERT_GT(Wire.size(), 3U);
    Wire.resize(Wire.size() - 3U);
    ClientHelloOutcome Outcome;
    const Prism::Fault::Failure Reset{Prism::Fault::Code::IoError,
        std::make_error_code(std::errc::connection_reset)};
    const auto Request = MakeClientHelloRequest(Context, ClientHelloInput{Wire, Reset, &Outcome});
    const auto Inner = Request.Inner;

    RunTerminalScenario(Context, RunClientHello(Request));

    EXPECT_FALSE(Outcome.HandshakeSucceeded);
    ExpectFailure(Outcome.FirstHandshakeFailure, Shadowtls::FailureFromFault(Reset, Wire.size()));
    ExpectFailure(Outcome.StickyHandshakeFailure, Shadowtls::FailureFromFault(Reset, Wire.size()));
    EXPECT_EQ(Inner->ReadCount(), 2U);
    EXPECT_EQ(Inner->CloseCount(), 1U);
    EXPECT_TRUE(Outcome.CloseSucceeded);
    EXPECT_TRUE(Outcome.ConnDrainSucceeded);
    EXPECT_TRUE(Outcome.InnerDrainSucceeded);
}

TEST(ShadowtlsRecordTerminal, ServerHelloRecordPrecedesSameReadNativeReset)
{
    Net::io_context Context;
    const auto Wire = MakeServerHelloRecord();
    ServerRecordOutcome Outcome;
    const Prism::Fault::Failure Reset{Prism::Fault::Code::IoError,
        std::make_error_code(std::errc::connection_reset)};
    auto Inner = std::make_shared<RecFake>(Context.get_executor(), ToBytes(Wire), Reset);

    RunTerminalScenario(Context, RunServerRecord({Inner, &Outcome}));

    EXPECT_TRUE(Outcome.RecordSucceeded);
    EXPECT_TRUE(Outcome.ServerHelloParsed);
    EXPECT_EQ(Outcome.Record, Wire);
    ASSERT_EQ(Outcome.ServerRandom.size(), Shadowtls::TlsRndSize);
    EXPECT_EQ(Outcome.ServerRandom.front(), 0x80U);
    ExpectFailure(Outcome.StickyFailure, Shadowtls::FailureFromFault(Reset, Wire.size()));
    EXPECT_EQ(Inner->ReadCount(), 2U);
    EXPECT_EQ(Inner->CloseCount(), 1U);
    EXPECT_TRUE(Outcome.CloseSucceeded);
    EXPECT_TRUE(Outcome.InnerDrainSucceeded);
}

TEST(ShadowtlsRecordTerminal, ServerHelloRecordPrecedesSameReadEof)
{
    Net::io_context Context;
    const auto Wire = MakeServerHelloRecord();
    ServerRecordOutcome Outcome;
    const Prism::Fault::Failure Eof{Prism::Fault::Code::Eof};
    auto Inner = std::make_shared<RecFake>(Context.get_executor(), ToBytes(Wire), Eof);

    RunTerminalScenario(Context, RunServerRecord({Inner, &Outcome}));

    EXPECT_TRUE(Outcome.RecordSucceeded);
    EXPECT_TRUE(Outcome.ServerHelloParsed);
    EXPECT_EQ(Outcome.Record, Wire);
    ASSERT_EQ(Outcome.ServerRandom.size(), Shadowtls::TlsRndSize);
    EXPECT_EQ(Outcome.ServerRandom.front(), 0x80U);
    ExpectFailure(Outcome.StickyFailure, Shadowtls::FailureFromFault(Eof, Wire.size()));
    EXPECT_EQ(Inner->ReadCount(), 2U);
    EXPECT_EQ(Inner->CloseCount(), 1U);
    EXPECT_TRUE(Outcome.CloseSucceeded);
    EXPECT_TRUE(Outcome.InnerDrainSucceeded);
}

TEST(ShadowtlsRecordTerminal, PartialServerHelloKeepsNativeFailureSticky)
{
    Net::io_context Context;
    auto Wire = MakeServerHelloRecord();
    ASSERT_GT(Wire.size(), 3U);
    Wire.resize(Wire.size() - 3U);
    ServerRecordOutcome Outcome;
    const Prism::Fault::Failure Reset{Prism::Fault::Code::IoError,
        std::make_error_code(std::errc::connection_reset)};
    auto Inner = std::make_shared<RecFake>(Context.get_executor(), ToBytes(Wire), Reset);

    RunTerminalScenario(Context, RunServerRecord({Inner, &Outcome}));

    EXPECT_FALSE(Outcome.RecordSucceeded);
    ExpectFailure(Outcome.FirstFailure, Shadowtls::FailureFromFault(Reset, Wire.size()));
    ExpectFailure(Outcome.StickyFailure, Shadowtls::FailureFromFault(Reset, Wire.size()));
    EXPECT_EQ(Inner->ReadCount(), 2U);
    EXPECT_EQ(Inner->CloseCount(), 1U);
    EXPECT_TRUE(Outcome.CloseSucceeded);
    EXPECT_TRUE(Outcome.InnerDrainSucceeded);
}

TEST(ShadowtlsRecordTerminal, HandoverKeepsAdvancedProtectionAndFirstPayload)
{
    Net::io_context Context;
    auto Wire = MakeClientHelloRecord();
    const std::array<std::uint8_t, Shadowtls::TlsRndSize> Random{0x42};
    Detail::RecProtect Encoder({"pw", Random, Shadowtls::TagClient});
    Detail::RecProtect Reader({"pw", Random, Shadowtls::TagClient});
    Detail::RecProtect Writer({"pw", Random, Shadowtls::TagServer});
    const std::array<std::uint8_t, 5> First{'h', 'e', 'l', 'l', 'o'};
    const std::array<std::uint8_t, 2> Second{'x', 'y'};
    std::vector<std::uint8_t> Record, Pending;
    ASSERT_EQ(Encoder.Encode(First, Record), Prism::Error::None);
    ASSERT_EQ(Reader.Decode(Record, Pending), Prism::Error::None);
    ASSERT_EQ(Encoder.Encode(Second, Record), Prism::Error::None);
    Wire.insert(Wire.end(), Record.begin(), Record.end());
    const Prism::Fault::Failure Eof{Prism::Fault::Code::Eof};
    auto Inner = std::make_shared<RecFake>(Context.get_executor(), ToBytes(Wire), Eof);
    auto Connection = std::make_shared<Detail::ShadowTlsSession<>>(Inner, "pw");
    ProtectedReadOutcome Outcome;
    RunTerminalScenario(Context,
        RunHandoverReads({{Inner, Connection, &Outcome},
            {std::move(Writer), std::move(Reader), std::move(Pending), std::nullopt}}));
    ASSERT_TRUE(Outcome.HandshakeSucceeded);
    ASSERT_TRUE(Outcome.ProtectionSucceeded);
    EXPECT_EQ(Outcome.Reads[0].Data, "hel");
    EXPECT_EQ(Outcome.Reads[1].Data, "lo");
    EXPECT_EQ(Outcome.Reads[2].Data, "xy");
    for (std::size_t Index = 3; Index < Outcome.Reads.size(); ++Index)
        ExpectFault(Outcome.Reads[Index].Failure, Eof);
    EXPECT_EQ(Inner->ReadCount(), 3U);
}

TEST(ShadowtlsRecordTerminal, HandoverKeepsPriorTerminalAfterPendingPayload)
{
    Net::io_context Context;
    const auto Wire = MakeClientHelloRecord();
    const std::array<std::uint8_t, Shadowtls::TlsRndSize> Random{0x42};
    Detail::RecProtect Encoder({"pw", Random, Shadowtls::TagClient});
    Detail::RecProtect Reader({"pw", Random, Shadowtls::TagClient});
    Detail::RecProtect Writer({"pw", Random, Shadowtls::TagServer});
    const std::array<std::uint8_t, 5> First{'h', 'e', 'l', 'l', 'o'};
    std::vector<std::uint8_t> Record, Pending;
    ASSERT_EQ(Encoder.Encode(First, Record), Prism::Error::None);
    ASSERT_EQ(Reader.Decode(Record, Pending), Prism::Error::None);
    const Prism::Fault::Failure Reset{Prism::Fault::Code::IoError,
        std::make_error_code(std::errc::connection_reset)};
    const Prism::Fault::Failure Eof{Prism::Fault::Code::Eof};
    auto Inner = std::make_shared<RecFake>(Context.get_executor(), ToBytes(Wire), Reset);
    auto Connection = std::make_shared<Detail::ShadowTlsSession<>>(Inner, "pw");
    ProtectedReadOutcome Outcome;
    RunTerminalScenario(Context,
        RunHandoverReads({{Inner, Connection, &Outcome},
            {std::move(Writer), std::move(Reader), std::move(Pending), Shadowtls::FailureFromFault(Eof)}}));
    ASSERT_TRUE(Outcome.HandshakeSucceeded);
    ASSERT_TRUE(Outcome.ProtectionSucceeded);
    EXPECT_EQ(Outcome.Reads[0].Data, "hel");
    EXPECT_EQ(Outcome.Reads[1].Data, "lo");
    for (std::size_t Index = 2; Index < Outcome.Reads.size(); ++Index)
        ExpectFault(Outcome.Reads[Index].Failure, Reset);
    EXPECT_EQ(Inner->ReadCount(), 2U);
}

TEST(ShadowtlsRecordTerminal, HandoverTerminalFollowsPendingPayloadWithoutCarrierRead)
{
    Net::io_context Context;
    const auto Wire = MakeClientHelloRecord();
    const std::array<std::uint8_t, Shadowtls::TlsRndSize> Random{0x42};
    Detail::RecProtect Encoder({"pw", Random, Shadowtls::TagClient});
    Detail::RecProtect Reader({"pw", Random, Shadowtls::TagClient});
    Detail::RecProtect Writer({"pw", Random, Shadowtls::TagServer});
    const std::array<std::uint8_t, 1> First{'x'};
    std::vector<std::uint8_t> Record, Pending;
    ASSERT_EQ(Encoder.Encode(First, Record), Prism::Error::None);
    ASSERT_EQ(Reader.Decode(Record, Pending), Prism::Error::None);
    const Prism::Fault::Failure Eof{Prism::Fault::Code::Eof};
    auto Inner = std::make_shared<RecFake>(Context.get_executor(), ToBytes(Wire), Prism::Fault::Failure{});
    auto Connection = std::make_shared<Detail::ShadowTlsSession<>>(Inner, "pw");
    ProtectedReadOutcome Outcome;
    RunTerminalScenario(Context,
        RunHandoverReads({{Inner, Connection, &Outcome},
            {std::move(Writer), std::move(Reader), std::move(Pending), Shadowtls::FailureFromFault(Eof)}}));
    ASSERT_TRUE(Outcome.HandshakeSucceeded);
    ASSERT_TRUE(Outcome.ProtectionSucceeded);
    EXPECT_EQ(Outcome.Reads[0].Data, "x");
    for (std::size_t Index = 1; Index < Outcome.Reads.size(); ++Index)
        ExpectFault(Outcome.Reads[Index].Failure, Eof);
    EXPECT_EQ(Inner->ReadCount(), 2U);
}
