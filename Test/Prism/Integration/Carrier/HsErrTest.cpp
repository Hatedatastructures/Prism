/**
 * @file HsErrTest.cpp
 * @brief AnyTLS、ShadowTLS 与 Restls Conn 错误测试。
 */
#include "ErrFix.hpp"

/** @brief 验证 Restls 服务端拒绝过长的随机数。 */
auto RunRestlsReadBadLength(SharedIoCarrier ClientEndpoint, SharedIoCarrier ServerEndpoint)
    -> Net::awaitable<void>
{
    // ServerRandom 长度非法（33 字节）→ bad_length
    auto Server = std::make_shared<Restls::Detail::Conn<>>(
    ServerEndpoint, "pw");
    const std::array<std::uint8_t, 33> LongRandom{};
    const auto ErrorValue =
    co_await Server->ReadHandshake(std::span<const std::uint8_t>(LongRandom));
    EXPECT_FALSE(ErrorValue);
    if (ErrorValue) co_return;
    EXPECT_EQ(ErrorValue.error().Code, Error::BadLength);
    co_await ExpectCloseTransmission(Server);
    co_return;
}


/** @brief 验证 Restls 客户端拒绝过短的随机数。 */
auto RunRestlsWriteBadLength(SharedIoCarrier ClientEndpoint, SharedIoCarrier ServerEndpoint)
    -> Net::awaitable<void>
{
    // ServerRandom 长度非法（31 字节）→ bad_length
    auto Client = std::make_shared<Restls::Detail::Conn<>>(
    ClientEndpoint, "pw");
    const std::array<std::uint8_t, 31> ShortRandom{};
    const auto ErrorValue =
    co_await Client->WriteHandshake(std::span<const std::uint8_t>(ShortRandom));
    EXPECT_FALSE(ErrorValue);
    if (ErrorValue) co_return;
    EXPECT_EQ(ErrorValue.error().Code, Error::BadLength);
    co_await ExpectCloseTransmission(Client);
    co_return;
}

/** @brief 验证 Restls 未握手数据面映射为 typed IoError 并完成关闭。 */
auto CheckRestlsNotOpenReadWrite(
    const std::shared_ptr<Restls::Detail::Conn<>> &Connection)
    -> Net::awaitable<void>
{
    std::array<std::byte, 64> Buffer{};
    const auto Read = co_await Connection->ReadSome(Buffer);
    EXPECT_EQ(Read.Bytes, 0U);
    EXPECT_EQ(Read.Failure.Code, PrismApi::Fault::Code::IoError);
    EXPECT_FALSE(Read.Failure.Native);
    EXPECT_EQ(PrismApi::Fault::ToNative(Read.Failure),
              PrismApi::Fault::MakeErrorCode(PrismApi::Fault::Code::IoError));

    const auto Write = co_await Connection->WriteSome(
        std::span<const std::byte>(Buffer.data(), 4));
    EXPECT_EQ(Write.Bytes, 0U);
    EXPECT_EQ(Write.Failure.Code, PrismApi::Fault::Code::IoError);
    EXPECT_FALSE(Write.Failure.Native);
    EXPECT_EQ(PrismApi::Fault::ToNative(Write.Failure),
              PrismApi::Fault::MakeErrorCode(PrismApi::Fault::Code::IoError));
    co_await ExpectCloseTransmission(Connection);
}


/** @brief 验证 AnyTLS 服务端在读取握手帧前遇到对端关闭时报告 EOF。 */
auto RunAnyTlsReadEof(SharedIoCarrier ClientEndpoint, SharedIoCarrier ServerEndpoint)
    -> Net::awaitable<void>
{
    // 对端直接关闭后，服务端读取帧头时报告 EOF。
    auto Server =
    std::make_shared<Anytls::Conn<>>(
    ServerEndpoint, "pw");
    co_await ExpectCloseTransmission(ClientEndpoint);
    const auto ErrorValue = co_await Server->ReadHandshake();
    EXPECT_FALSE(ErrorValue);
    if (ErrorValue) co_return;
    EXPECT_EQ(ErrorValue.error().Code, Prism::Fault::Code::Eof);
    co_await ExpectCloseTransmission(Server);
    co_return;
}

/**
 * @brief 验证 AnyTLS 握手写入在对端关闭后报告 ConnectionAborted。
 * @param ClientEndpoint 按值持有的客户端载体。
 * @param ServerEndpoint 按值持有的服务端载体。
 * @return 执行场景检查的异步任务。
 */
auto RunAnyTlsWriteHandshakeIoError(
    SharedIoCarrier ClientEndpoint,
    SharedIoCarrier ServerEndpoint)
    -> Net::awaitable<void>
{
    auto Client = std::make_shared<Anytls::Conn<>>(ClientEndpoint, "pw");
    co_await ExpectCloseTransmission(ServerEndpoint);
    const auto ErrorValue = co_await Client->WriteHandshake();
    EXPECT_FALSE(ErrorValue);
    if (ErrorValue) co_return;
    EXPECT_EQ(ErrorValue.error().Code, Prism::Fault::Code::ConnectionAborted);
    EXPECT_FALSE(ErrorValue.error().Native);
    co_await ExpectCloseTransmission(Client);
}

/**
 * @brief 验证 ShadowTLS 读取握手时对端关闭会报告 EOF。
 * @param ClientEndpoint 按值持有的客户端载体。
 * @param ServerEndpoint 按值持有的服务端载体。
 * @return 执行场景检查的异步任务。
 */
auto RunShadowTlsReadHandshakeEof(
    SharedIoCarrier ClientEndpoint,
    SharedIoCarrier ServerEndpoint)
    -> Net::awaitable<void>
{
    auto Server = std::make_shared<Shadowtls::Detail::Conn<>>(ServerEndpoint, "pw");
    co_await ExpectCloseTransmission(ClientEndpoint);
    const auto ErrorValue = co_await Server->ReadHandshake();
    EXPECT_FALSE(ErrorValue);
    if (ErrorValue) co_return;
    EXPECT_EQ(ErrorValue.error().Code, Prism::Fault::Code::Eof);
    co_await ExpectCloseTransmission(Server);
}

/**
 * @brief 验证 ShadowTLS 握手写入在对端关闭后报告 ConnectionAborted。
 * @param ClientEndpoint 按值持有的客户端载体。
 * @param ServerEndpoint 按值持有的服务端载体。
 * @return 执行场景检查的异步任务。
 */
auto RunShadowTlsWriteHandshakeIoError(
    SharedIoCarrier ClientEndpoint,
    SharedIoCarrier ServerEndpoint)
    -> Net::awaitable<void>
{
    const auto ServerRandom = MakeRandom(0x33, Shadowtls::TlsRndSize);
    const auto ClientRandom = MakeRandom(0x44, Shadowtls::TlsRndSize);
    auto Client = std::make_shared<Shadowtls::Detail::Conn<>>(ClientEndpoint, "pw");
    co_await ExpectCloseTransmission(ServerEndpoint);
    const auto ErrorValue = co_await Client->WriteHandshake(
        std::span<const std::uint8_t>(ServerRandom),
        std::span<const std::uint8_t>(ClientRandom));
    EXPECT_FALSE(ErrorValue);
    if (ErrorValue) co_return;
    EXPECT_EQ(ErrorValue.error().Code, Prism::Fault::Code::ConnectionAborted);
    EXPECT_FALSE(ErrorValue.error().Native);
    co_await ExpectCloseTransmission(Client);
}


auto RunAnyTlsPartialFrame(SharedIoCarrier Client, SharedIoCarrier Server)
    -> Net::awaitable<void>;

auto RunAnyTlsBadAuth(SharedIoCarrier Client, SharedIoCarrier Server)
    -> Net::awaitable<void>;

auto RunShadowTlsBadAuth(SharedIoCarrier Client, SharedIoCarrier Server)
    -> Net::awaitable<void>;

TEST(StealthAnyTlsConnError, ReadHandshakeEof)
    {
        Net::io_context Context;
        auto Pair = MakeOwnedMemoryPair(Context.get_executor());
        auto& [ClientEndpoint, ServerEndpoint] = Pair;

        RunMemoryCase(Context, Pair, RunAnyTlsReadEof(ClientEndpoint, ServerEndpoint));

    }

    TEST(StealthAnyTlsConnError, ReadHandshakePartialFrameEof)
    {
        Net::io_context Context;
        auto Pair = MakeOwnedMemoryPair(Context.get_executor());
        auto& [ClientEndpoint, ServerEndpoint] = Pair;

        RunMemoryCase(Context, Pair, RunAnyTlsPartialFrame(ClientEndpoint, ServerEndpoint));

    }

    TEST(StealthAnyTlsConnError, ReadHandshakeBadAuth)
    {
        Net::io_context Context;
        auto Pair = MakeOwnedMemoryPair(Context.get_executor());
        auto& [ClientEndpoint, ServerEndpoint] = Pair;

        RunMemoryCase(Context, Pair, RunAnyTlsBadAuth(ClientEndpoint, ServerEndpoint));
    }

    TEST(StealthAnyTlsConnError, WriteHandshakeIoError)
    {
        Net::io_context Context;
        auto Pair = MakeOwnedMemoryPair(Context.get_executor());
        auto& [ClientEndpoint, ServerEndpoint] = Pair;

        RunMemoryCase(Context, Pair,
                      RunAnyTlsWriteHandshakeIoError(ClientEndpoint, ServerEndpoint));
    }

    TEST(StealthAnyTlsConnError, NotOpenReadWrite)
    {
        Net::io_context Context;
        auto Pair = MakeOwnedMemoryPair(Context.get_executor());
        auto& [ClientEndpoint, ServerEndpoint] = Pair;
        auto Conn = std::make_shared<Anytls::Conn<>>(ClientEndpoint, "pw");
        RunMemoryCase(Context, Pair, CheckNotOpenReadWrite(Conn));
    }

    // =========================================================================
    // ShadowTLS v3 Conn 错误路径
    // =========================================================================

    TEST(StealthShadowTlsConnError, ReadHandshakeEof)
    {
        Net::io_context Context;
        auto Pair = MakeOwnedMemoryPair(Context.get_executor());
        auto& [ClientEndpoint, ServerEndpoint] = Pair;

        RunMemoryCase(Context, Pair,
                      RunShadowTlsReadHandshakeEof(ClientEndpoint, ServerEndpoint));
    }

    TEST(StealthShadowTlsConnError, ReadHandshakeRejectsOverreportedRead)
    {
        Net::io_context Context;
        auto Raw = std::make_shared<Prism::MockTrans>(Context.get_executor());
        Raw->OverreportRead = true;
        auto Server = std::make_shared<Shadowtls::Detail::Conn<>>(Raw, "pw");

        RunCoroutine(Context,
                 [&]() -> Net::awaitable<void>
                 {
                     const auto ErrorValue = co_await Server->ReadHandshake();
                     EXPECT_FALSE(ErrorValue);
                     if (ErrorValue) co_return;
                      EXPECT_EQ(ErrorValue.error().Code, Prism::Fault::Code::IoError);
                      EXPECT_FALSE(ErrorValue.error().Native);
                     EXPECT_EQ(Raw->ReadsDone, 1u);
                 });

        CheckTransmissionClose(DriveCloseTransmission(Context, Server));
    }

    TEST(StealthShadowTlsConnError, ReadHandshakeBadAuth)
    {
        Net::io_context Context;
        auto Pair = MakeOwnedMemoryPair(Context.get_executor());
        auto& [ClientEndpoint, ServerEndpoint] = Pair;
        RunMemoryCase(Context, Pair, RunShadowTlsBadAuth(ClientEndpoint, ServerEndpoint));
    }

    TEST(StealthShadowTlsConnError, WriteHandshakeIoError)
    {
        Net::io_context Context;
        auto Pair = MakeOwnedMemoryPair(Context.get_executor());
        auto& [ClientEndpoint, ServerEndpoint] = Pair;
        RunMemoryCase(Context, Pair,
                      RunShadowTlsWriteHandshakeIoError(ClientEndpoint, ServerEndpoint));
    }

    TEST(StealthShadowTlsConnError, NotOpenReadWrite)
    {
        Net::io_context Context;
        auto Pair = MakeOwnedMemoryPair(Context.get_executor());
        auto& [ClientEndpoint, ServerEndpoint] = Pair;
        auto Conn =
            std::make_shared<Shadowtls::Detail::Conn<>>(ClientEndpoint, "pw");
        RunMemoryCase(Context, Pair, CheckNotOpenReadWrite(Conn));
    }

    /// 验证 AnyTLS 帧头部分写入后半关闭会返回 EOF。
    auto RunAnyTlsPartialFrame(SharedIoCarrier Client, SharedIoCarrier Server)
        -> Net::awaitable<void>
    {
        auto Connection = std::make_shared<Anytls::Conn<>>(
            Server, "pw");
        std::string Frame;
        EXPECT_EQ(Anytls::BuildAuthFrame("pw", 16, Frame), Error::None);
        const auto Write = co_await Client->WriteSome(
            AsBytes(AsU8(Frame).first(Anytls::AuthFrameHdrlen)));
        ExpectFullWrite(Write, Anytls::AuthFrameHdrlen);
        const auto Shutdown = co_await Client->WriteShutdown();
        EXPECT_TRUE(Shutdown);
        const auto Result = co_await Connection->ReadHandshake();
        EXPECT_FALSE(Result);
        if (Result) co_return;
        EXPECT_EQ(Result.error().Code, Prism::Fault::Code::Eof);
        co_await ExpectCloseTransmission(Connection);
    }

    /// 验证 AnyTLS 错误密码会被服务端拒绝。
    auto RunAnyTlsBadAuth(SharedIoCarrier Client, SharedIoCarrier Server)
        -> Net::awaitable<void>
    {
        auto Connection = std::make_shared<Anytls::Conn<>>(
            Server, "Expect-pw");
        std::string Frame;
        EXPECT_EQ(Anytls::BuildAuthFrame("wrong-pw", 16, Frame), Error::None);
        const auto Write = co_await Client->WriteSome(AsBytes(AsU8(Frame)));
        ExpectFullWrite(Write, Frame.size());
        const auto Result = co_await Connection->ReadHandshake();
        EXPECT_FALSE(Result);
        if (Result) co_return;
        EXPECT_EQ(Result.error().Code, Prism::Fault::Code::AuthFailed);
        co_await ExpectCloseTransmission(Connection);
    }

    /// 验证 ShadowTLS 错误密码的 ClientHello 会被拒绝。
    auto RunShadowTlsBadAuth(SharedIoCarrier Client, SharedIoCarrier Server)
        -> Net::awaitable<void>
    {
        const auto ServerRandom = MakeRandom(0x11, Shadowtls::TlsRndSize);
        const auto ClientRandom = MakeRandom(0x22, Shadowtls::TlsRndSize);
        auto ClientConnection = std::make_shared<Shadowtls::Detail::Conn<>>(
            Client, "wrong-pw");
        const auto WriteResult = co_await ClientConnection->WriteHandshake(
            std::span<const std::uint8_t>(ServerRandom),
            std::span<const std::uint8_t>(ClientRandom));
        EXPECT_TRUE(WriteResult);
        auto ServerConnection = std::make_shared<Shadowtls::Detail::Conn<>>(
            Server, "Expect-pw");
        const auto ReadResult = co_await ServerConnection->ReadHandshake();
        EXPECT_FALSE(ReadResult);
        if (ReadResult) co_return;
        EXPECT_EQ(ReadResult.error().Code, Prism::Fault::Code::AuthFailed);
        co_await ExpectCloseTransmission(ClientConnection);
        co_await ExpectCloseTransmission(ServerConnection);
    }

    // =========================================================================
    // Restls Conn 错误路径
    // =========================================================================

    TEST(StealthRestlsConnError, WriteHandshakeBadLength)
    {
        Net::io_context Context;
        auto Pair = MakeOwnedMemoryPair(Context.get_executor());
        auto& [ClientEndpoint, ServerEndpoint] = Pair;

        RunMemoryCase(Context, Pair, RunRestlsWriteBadLength(ClientEndpoint, ServerEndpoint));
    }

    TEST(StealthRestlsConnError, ReadHandshakeBadLength)
    {
        Net::io_context Context;
        auto Pair = MakeOwnedMemoryPair(Context.get_executor());
        auto& [ClientEndpoint, ServerEndpoint] = Pair;

        RunMemoryCase(Context, Pair, RunRestlsReadBadLength(ClientEndpoint, ServerEndpoint));
    }

    TEST(StealthRestlsConnError, NotOpenReadWrite)
    {
        Net::io_context Context;
        auto Pair = MakeOwnedMemoryPair(Context.get_executor());
        auto& [ClientEndpoint, ServerEndpoint] = Pair;
        auto Conn = std::make_shared<Restls::Detail::Conn<>>(ClientEndpoint, "pw");
        RunMemoryCase(Context, Pair, CheckRestlsNotOpenReadWrite(Conn));
    }

    // =========================================================================
    // TrustTunnel Conn 错误路径
    // =========================================================================
