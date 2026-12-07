/** @file ReadTest.cpp @brief 生产 ClientHello 读取路径的前缀、终态和字节保全。 */
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <system_error>
#include <vector>

#include "../Tls/TlsHelp.hpp"

namespace
{
    /**
     * @brief 核对探测缓冲保存的全部输入字节。
     * @param Buffer 同步借用的探测缓冲。
     * @param Expected 同步借用的预期字节。
     */
    auto ExpectStored(const rec::ProbeBuf& Buffer, std::span<const std::byte> Expected)
        -> void
    {
        const auto Actual = Buffer.Data();
        ASSERT_EQ(Actual.size(), Expected.size());
        EXPECT_TRUE(std::equal(Actual.begin(), Actual.end(), Expected.begin(), Expected.end()));
    }
} // namespace

TEST(TlsReassemblyTest, ClientHelloReportsEmptyEof)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Eof = Prism::Fault::MakeErrorCode(Prism::Fault::Code::Eof);
    Transport->Push({}, Eof);
    rec::ProbeBuf Buffer(rec::MaxTlsClientHelloBytes, MakeTlsReassemblyBytePool());
    ReadOutcome Outcome;

    ReadHello(ReadHelloRequest{Io, Transport, Buffer, Outcome});

    EXPECT_EQ(Outcome.Error, Prism::Error::UnexpectedEof);
    EXPECT_TRUE(Buffer.Data().empty());
    EXPECT_EQ(Buffer.Terminal().Code, Prism::Fault::Code::Eof);
    EXPECT_EQ(Buffer.Terminal().Native, Eof);
}

TEST(TlsReassemblyTest, ClientHelloPreservesPartialHeaderAndReset)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Prefix = AsBytes({0x16, 0x03});
    const auto Reset = std::make_error_code(std::errc::connection_reset);
    Transport->Push(Prefix, Reset);
    rec::ProbeBuf Buffer(rec::MaxTlsClientHelloBytes, MakeTlsReassemblyBytePool());
    ReadOutcome Outcome;

    ReadHello(ReadHelloRequest{Io, Transport, Buffer, Outcome});

    EXPECT_EQ(Outcome.Error, Prism::Error::IoError);
    ExpectStored(Buffer, Prefix);
    EXPECT_EQ(Buffer.Terminal().Code, Prism::Fault::Code::ConnectionReset);
    EXPECT_EQ(Buffer.Terminal().Native, Reset);
}

TEST(TlsReassemblyTest, ClientHelloPreservesPartialHeaderAndEof)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Prefix = AsBytes({0x16, 0x03});
    const auto Eof = Prism::Fault::MakeErrorCode(Prism::Fault::Code::Eof);
    Transport->Push(Prefix, Eof);
    rec::ProbeBuf Buffer(rec::MaxTlsClientHelloBytes, MakeTlsReassemblyBytePool());
    ReadOutcome Outcome;

    ReadHello(ReadHelloRequest{Io, Transport, Buffer, Outcome});

    EXPECT_EQ(Outcome.Error, Prism::Error::UnexpectedEof);
    ExpectStored(Buffer, Prefix);
    EXPECT_EQ(Buffer.Terminal().Code, Prism::Fault::Code::Eof);
    EXPECT_EQ(Buffer.Terminal().Native, Eof);
}

TEST(TlsReassemblyTest, ClientHelloPreservesPartialBodyAndEof)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Wire = MakeRecord(0x16, MakeClientHello("partial.example", {"h2"}, false));
    const std::vector<std::uint8_t> Partial(Wire.begin(), Wire.begin() + rec::TlsRecordHeaderSize + 2U);
    const auto Prefix = AsBytes(Partial);
    const auto Eof = Prism::Fault::MakeErrorCode(Prism::Fault::Code::Eof);
    Transport->Push(Prefix, Eof);
    rec::ProbeBuf Buffer(rec::MaxTlsClientHelloBytes, MakeTlsReassemblyBytePool());
    ReadOutcome Outcome;

    ReadHello(ReadHelloRequest{Io, Transport, Buffer, Outcome});

    EXPECT_EQ(Outcome.Error, Prism::Error::UnexpectedEof);
    ExpectStored(Buffer, Prefix);
    EXPECT_EQ(Buffer.Terminal().Code, Prism::Fault::Code::Eof);
    EXPECT_EQ(Buffer.Terminal().Native, Eof);
}

TEST(TlsReassemblyTest, ClientHelloPreservesPartialBodyAndReset)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Wire = MakeRecord(0x16, MakeClientHello("partial.example", {"h2"}, false));
    const std::vector<std::uint8_t> Partial(Wire.begin(), Wire.begin() + rec::TlsRecordHeaderSize + 2U);
    const auto Prefix = AsBytes(Partial);
    const auto Reset = std::make_error_code(std::errc::connection_reset);
    Transport->Push(Prefix, Reset);
    rec::ProbeBuf Buffer(rec::MaxTlsClientHelloBytes, MakeTlsReassemblyBytePool());
    ReadOutcome Outcome;

    ReadHello(ReadHelloRequest{Io, Transport, Buffer, Outcome});

    EXPECT_EQ(Outcome.Error, Prism::Error::IoError);
    ExpectStored(Buffer, Prefix);
    EXPECT_EQ(Buffer.Terminal().Code, Prism::Fault::Code::ConnectionReset);
    EXPECT_EQ(Buffer.Terminal().Native, Reset);
}

TEST(TlsReassemblyTest, ClientHelloPreservesPreviouslyReadBodyBeforeEof)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Wire = MakeRecord(0x16, MakeClientHello("partial.example", {"h2"}, false));
    const std::vector<std::uint8_t> Partial(Wire.begin(), Wire.begin() + rec::TlsRecordHeaderSize + 2U);
    const auto Prefix = AsBytes(Partial);
    const auto Eof = Prism::Fault::MakeErrorCode(Prism::Fault::Code::Eof);
    Transport->Push(Prefix);
    Transport->Push({}, Eof);
    rec::ProbeBuf Buffer(rec::MaxTlsClientHelloBytes, MakeTlsReassemblyBytePool());
    ReadOutcome Outcome;

    ReadHello(ReadHelloRequest{Io, Transport, Buffer, Outcome});

    EXPECT_EQ(Outcome.Error, Prism::Error::UnexpectedEof);
    ExpectStored(Buffer, Prefix);
    EXPECT_EQ(Buffer.Terminal().Code, Prism::Fault::Code::Eof);
    EXPECT_EQ(Buffer.Terminal().Native, Eof);
}

TEST(TlsReassemblyTest, ClientHelloParsesCompleteBytesBeforeReset)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Wire = AsBytes(MakeRecord(0x16, MakeClientHello("complete.example", {"h2"}, false)));
    const auto Reset = std::make_error_code(std::errc::connection_reset);
    Transport->Push(Wire, Reset);
    rec::ProbeBuf Buffer(rec::MaxTlsClientHelloBytes, MakeTlsReassemblyBytePool());
    ReadOutcome Outcome;

    ReadHello(ReadHelloRequest{Io, Transport, Buffer, Outcome});

    EXPECT_EQ(Outcome.Error, Prism::Error::None);
    EXPECT_EQ(Outcome.Features.ServerName, "complete.example");
    ExpectStored(Buffer, Wire);
    EXPECT_EQ(Buffer.Terminal().Code, Prism::Fault::Code::ConnectionReset);
    EXPECT_EQ(Buffer.Terminal().Native, Reset);
}

TEST(TlsReassemblyTest, ClientHelloParsesCompleteBytesBeforeEof)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Wire = AsBytes(MakeRecord(0x16, MakeClientHello("complete.example", {"h2"}, false)));
    const auto Eof = Prism::Fault::MakeErrorCode(Prism::Fault::Code::Eof);
    Transport->Push(Wire, Eof);
    rec::ProbeBuf Buffer(rec::MaxTlsClientHelloBytes, MakeTlsReassemblyBytePool());
    ReadOutcome Outcome;

    ReadHello(ReadHelloRequest{Io, Transport, Buffer, Outcome});

    EXPECT_EQ(Outcome.Error, Prism::Error::None);
    EXPECT_EQ(Outcome.Features.ServerName, "complete.example");
    ExpectStored(Buffer, Wire);
    EXPECT_EQ(Buffer.Terminal().Code, Prism::Fault::Code::Eof);
    EXPECT_EQ(Buffer.Terminal().Native, Eof);
}

TEST(TlsReassemblyTest, ClientHelloContinuesAfterSeededPrefix)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const auto Wire = AsBytes(MakeRecord(0x16, MakeClientHello("seeded.example", {"h2"}, false)));
    constexpr std::size_t PrefixSize = 2;
    Transport->Push(std::vector<std::byte>(Wire.begin() + PrefixSize, Wire.end()));
    rec::ProbeBuf Buffer(rec::MaxTlsClientHelloBytes, MakeTlsReassemblyBytePool());
    ASSERT_TRUE(Buffer.Seed(std::span<const std::byte>(Wire).first(PrefixSize)));
    ReadOutcome Outcome;

    ReadHello(ReadHelloRequest{Io, Transport, Buffer, Outcome});

    EXPECT_EQ(Outcome.Error, Prism::Error::None);
    EXPECT_EQ(Outcome.Features.ServerName, "seeded.example");
    ExpectStored(Buffer, Wire);
    EXPECT_FALSE(Buffer.Terminal().Failed());
}
