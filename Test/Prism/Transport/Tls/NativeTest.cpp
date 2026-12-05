/**
 * @file NativeTest.cpp
 * @brief 验证原生 TLS 期限、预读回放及密钥并发使用。
 * @details 非 TLS 前缀保留读取终态。
 */

#include <gtest/gtest.h>
#include <TestSupport/Fixtures/Transport.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/steady_timer.hpp>

#include <array>
#include <barrier>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/nid.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Transport/NativeTls.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <TestSupport/Prism/MockTrans.hpp>

namespace
{

    namespace Net = boost::asio;
    using Prism::SharedIoCarrier;

    /**
     * @brief 运行协程并在上下文退出后重新抛出其异常。
     * @tparam Operation 可交给 co_spawn 的协程或协程入口类型。
     * @param Ioc 驱动协程的上下文，运行期间保持有效。
     * @param OperationValue 移入上下文执行的协程或入口。
     */
    template <typename Operation>
    auto RunCoro(Net::io_context& Ioc, Operation OperationValue)
        -> void
    {
        std::exception_ptr Failure;
        Ioc.restart();
        Net::co_spawn(Ioc, std::move(OperationValue),
                      [&Failure, &Ioc](std::exception_ptr Error)
                      {
                          Failure = std::move(Error);
                      });
        Ioc.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    /**
     * @brief 读取回放输入并保留首个失败。
     * @param Transport 借用的载体句柄，引用及对象须保持至协程结束。
     * @param Buffer 接收字节的缓冲，须保持至协程结束。
     * @return 等待结束后得到累计字节数和首个失败；零进度或超出剩余容量时提前结束。
     */
    auto ReadReplayBytes(const SharedIoCarrier& Transport, std::span<std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        Prism::IoResult Result;
        while (Result.Bytes < Buffer.size())
        {
            const auto Part = co_await Transport->ReadSome(Buffer.subspan(Result.Bytes));
            if (Result.Failure.Succeeded())
                Result.Failure = Part.Failure;
            if (Part.Bytes == 0 || Part.Bytes > Buffer.size() - Result.Bytes)
                co_return Result;
            Result.Bytes += Part.Bytes;
        }
        co_return Result;
    }

    /**
     * @brief 创建服务端 TLS 上下文。
     * @return 新建的上下文共享指针。
     */
    auto MakeTlsContext()
        -> std::shared_ptr<Net::ssl::context>
    {
        return std::make_shared<Net::ssl::context>(Net::ssl::context::tls_server);
    }

    /**
     * @brief 创建带自签名证书和私钥的服务端 TLS 上下文。
     * @return 准备成功时返回上下文，密钥或证书操作失败时返回空指针。
     */
    auto MakeTlsContextWithCertificate()
        -> std::shared_ptr<Net::ssl::context>
    {
        auto Context = MakeTlsContext();
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> Key(EVP_PKEY_new(), EVP_PKEY_free);
        std::unique_ptr<BIGNUM, decltype(&BN_free)> Exponent(BN_new(), BN_free);
        std::unique_ptr<RSA, decltype(&RSA_free)> RsaKey(RSA_new(), RSA_free);
        if (!Context || !Key || !Exponent || !RsaKey || BN_set_word(Exponent.get(), RSA_F4) != 1 ||
            RSA_generate_key_ex(RsaKey.get(), 2048, Exponent.get(), nullptr) != 1 ||
            EVP_PKEY_assign_RSA(Key.get(), RsaKey.get()) != 1)
        {
            return {};
        }
        (void)RsaKey.release();

        std::unique_ptr<X509, decltype(&X509_free)> Certificate(X509_new(), X509_free);
        if (!Certificate || X509_set_version(Certificate.get(), 2) != 1 ||
            ASN1_INTEGER_set(X509_get_serialNumber(Certificate.get()), 1) != 1 ||
            X509_gmtime_adj(X509_get_notBefore(Certificate.get()), 0) == nullptr ||
            X509_gmtime_adj(X509_get_notAfter(Certificate.get()), 24 * 60 * 60) == nullptr)
        {
            return {};
        }

        auto* Name = X509_get_subject_name(Certificate.get());
        constexpr unsigned char CommonName[] = "Prism Native TLS Test";
        if (!Name || X509_NAME_add_entry_by_txt(Name, "CN", MBSTRING_ASC, CommonName, -1, -1, 0) != 1 ||
            X509_set_issuer_name(Certificate.get(), Name) != 1 ||
            X509_set_pubkey(Certificate.get(), Key.get()) != 1 ||
            X509_sign(Certificate.get(), Key.get(), EVP_sha256()) <= 0 ||
            SSL_CTX_use_certificate(Context->native_handle(), Certificate.get()) != 1 ||
            SSL_CTX_use_PrivateKey(Context->native_handle(), Key.get()) != 1 ||
            SSL_CTX_check_private_key(Context->native_handle()) != 1)
        {
            return {};
        }
        return Context;
    }

    /**
     * @brief 从客户端 TLS 引擎提取首次握手输出。
     * @return 成功时返回握手字节，初始化或读取失败时返回空值。
     */
    auto MakeClientHello()
        -> std::optional<std::vector<std::uint8_t>>
    {
        Net::ssl::context Context(Net::ssl::context::tls_client);
        std::unique_ptr<SSL, decltype(&SSL_free)> Client(SSL_new(Context.native_handle()), SSL_free);
        if (!Client)
        {
            return std::nullopt;
        }

        auto* ReadBio = BIO_new(BIO_s_mem());
        auto* WriteBio = BIO_new(BIO_s_mem());
        if (!ReadBio || !WriteBio)
        {
            BIO_free(ReadBio);
            BIO_free(WriteBio);
            return std::nullopt;
        }
        SSL_set_bio(Client.get(), ReadBio, WriteBio);
        SSL_set_connect_state(Client.get());

        const auto HandshakeResult = SSL_do_handshake(Client.get());
        if (HandshakeResult == 1 || SSL_get_error(Client.get(), HandshakeResult) != SSL_ERROR_WANT_READ)
        {
            return std::nullopt;
        }

        auto* Outbound = SSL_get_wbio(Client.get());
        const auto Pending = BIO_ctrl_pending(Outbound);
        if (Pending == 0 || Pending > static_cast<std::size_t>((std::numeric_limits<int>::max)()))
        {
            return std::nullopt;
        }
        std::vector<std::uint8_t> ClientHello(Pending);
        const auto ReadBytes = BIO_read(Outbound, ClientHello.data(), static_cast<int>(Pending));
        if (ReadBytes != static_cast<int>(Pending))
        {
            return std::nullopt;
        }
        return ClientHello;
    }

    /** @brief 包装测试载体并记录关闭调用次数。 */
    class CloseCountingTransport final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 包装测试载体并沿用其执行器。
         * @param Inner 非空的下层测试载体，由本对象共享持有。
         */
        explicit CloseCountingTransport(std::shared_ptr<Prism::MockTrans> Inner)
            : Prism::IoCarrier(Inner->Executor()), Inner_(std::move(Inner))
        {
        }

        /**
         * @brief 查询下层载体的执行器。
         * @return 下层载体使用的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Inner_->Executor();
        }

        /**
         * @brief 查询下层载体是否打开。
         * @return 下层处于打开状态时为 true，否则为 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Inner_->IsOpen();
        }

        /**
         * @brief 借用下层测试载体。
         * @return 下层指针，本对象持有该载体期间有效。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier* override
        {
            return Inner_.get();
        }

        /**
         * @brief 向下层转发部分读取。
         * @param[out] Buffer 读取缓冲，须保持有效至完成处理返回。
         * @param Handler 接收读取字节数及错误的完成回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Inner_->ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 向下层转发部分写入。
         * @param Buffer 写入缓冲，须保持有效且不变至完成处理返回。
         * @param Handler 接收写入字节数及错误的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Inner_->WriteSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 记录关闭调用并向下层转发。
         * @return 下层的关闭结果；失败时包含错误。
         */
        auto OnClose()
            -> ControlResult override
        {
            ++CloseCalls;
            return Inner_->Close();
        }

        /**
         * @brief 向下层转发取消动作。
         * @return 下层的取消结果；失败时包含错误。
         */
        auto OnCancel()
            -> ControlResult override
        {
            return Inner_->Cancel();
        }

        /** @brief 已调用下层关闭动作的次数。 */
        std::size_t CloseCalls{0};

    private:
        /** @brief 被包装并共享持有的测试载体。 */
        std::shared_ptr<Prism::MockTrans> Inner_;

        /**
         * @brief 向下层转发写半关闭；没有下层时发布成功结果。
         * @param Handler 接收半关闭结果的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (auto* Inner = NextLayer())
            {
                Inner->WriteShutdown(std::move(Handler));
                return;
            }
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {});
        }
    };

    /** @brief 验证完整 ClientHello 后握手停滞使用配置期限并关闭载体。 */
    TEST(NativeTls, UsesConfiguredDeadlineForStalledCompleteClientHello)
    {
        Net::io_context Ioc;
        auto ClientHello = MakeClientHello();
        ASSERT_TRUE(ClientHello.has_value());
        ASSERT_GE(ClientHello->size(), std::size_t{5});
        EXPECT_EQ((*ClientHello)[0], 0x16U);
        EXPECT_EQ((*ClientHello)[1], 0x03U);

        auto Context = MakeTlsContextWithCertificate();
        ASSERT_NE(Context, nullptr);

        auto Raw = std::make_shared<Prism::MockTrans>(Ioc.get_executor());
        Raw->ToRead = std::move(*ClientHello);
        auto Counted = std::make_shared<CloseCountingTransport>(Raw);

        Prism::Transport::NativeTlsRequest Request;
        Request.Bytes = Prism::Testing::MakeTransportBytes();
        Request.Inbound = std::static_pointer_cast<Prism::IoCarrier>(Counted);
        Request.Context = std::move(Context);
        constexpr auto ConfiguredTimeout = std::chrono::milliseconds(100);
        Request.Timeout = ConfiguredTimeout;

        Prism::Transport::NativeTlsResult Result;
        bool Completed = false;
        bool WatchdogFired = false;
        std::exception_ptr Failure;
        std::chrono::steady_clock::time_point StartedAt{};
        Net::steady_timer Watchdog(Ioc);
        Watchdog.expires_after(std::chrono::seconds(2));
        Watchdog.async_wait(
            [&](boost::system::error_code Error)
            {
                if (!Error)
                {
                    WatchdogFired = true;
                    (void)Counted->Cancel();
                }
            });

        Net::co_spawn(
            Ioc,
            [&]() -> Net::awaitable<void>
            {
                StartedAt = std::chrono::steady_clock::now();
                Result = co_await Prism::Transport::UpgradeNativeTls(std::move(Request));
                Completed = true;
            },
            [&](std::exception_ptr Error)
            {
                Watchdog.cancel();
                Failure = std::move(Error);
            });
        Ioc.run();
        const auto Elapsed = std::chrono::steady_clock::now() - StartedAt;
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }

        EXPECT_TRUE(Completed);
        EXPECT_FALSE(WatchdogFired);
        EXPECT_GE(Elapsed, ConfiguredTimeout / 2);
        EXPECT_LT(Elapsed, std::chrono::milliseconds(500));
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::Timeout);
        EXPECT_EQ(Result.Transport, nullptr);
        EXPECT_TRUE(Result.Attempted);
        EXPECT_TRUE(Raw->IsClosed());
        EXPECT_EQ(Counted->CloseCalls, 1U);
    }

    /** @brief 验证非正期限在读取前拒绝请求并关闭载体。 */
    TEST(NativeTls, RejectsNonPositiveDeadlineBeforeReading)
    {
        Net::io_context Ioc;
        auto Context = MakeTlsContextWithCertificate();
        ASSERT_NE(Context, nullptr);

        auto Raw = std::make_shared<Prism::MockTrans>(Ioc.get_executor());
        Raw->ToRead = {0x16U, 0x03U};
        auto Counted = std::make_shared<CloseCountingTransport>(Raw);

        Prism::Transport::NativeTlsRequest Request;
        Request.Bytes = Prism::Testing::MakeTransportBytes();
        Request.Inbound = std::static_pointer_cast<Prism::IoCarrier>(Counted);
        Request.Context = std::move(Context);
        Request.Timeout = std::chrono::steady_clock::duration::zero();

        Prism::Transport::NativeTlsResult Result;
        bool Completed = false;
        bool WatchdogFired = false;
        std::exception_ptr Failure;
        Net::steady_timer Watchdog(Ioc);
        Watchdog.expires_after(std::chrono::seconds(2));
        Watchdog.async_wait(
            [&](boost::system::error_code Error)
            {
                if (!Error)
                {
                    WatchdogFired = true;
                    (void)Counted->Cancel();
                }
            });

        Net::co_spawn(
            Ioc,
            [&]() -> Net::awaitable<void>
            {
                Result = co_await Prism::Transport::UpgradeNativeTls(std::move(Request));
                Completed = true;
            },
            [&](std::exception_ptr Error)
            {
                Watchdog.cancel();
                Failure = std::move(Error);
            });
        Ioc.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }

        EXPECT_TRUE(Completed);
        EXPECT_FALSE(WatchdogFired);
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::Timeout);
        EXPECT_FALSE(Result.Attempted);
        EXPECT_EQ(Raw->ReadsDone, 0U);
        EXPECT_TRUE(Raw->IsClosed());
        EXPECT_EQ(Counted->CloseCalls, 1U);
    }

    /** @brief 验证单字节明文前缀与同时到达的读取错误均可回放。 */
    TEST(NativeTls, ReplaysOneBytePlainPrefixWhenReadReturnsErrorWithBytes)
    {
        Net::io_context Ioc;
        auto Raw = std::make_shared<Prism::MockTrans>(Ioc.get_executor());
        Raw->ToRead = {0x41U, 0x42U};
        Raw->ReadErrorBytes = 1;
        Raw->SetReadError(std::make_error_code(std::errc::connection_reset));

        Prism::Transport::NativeTlsResult Result;
        RunCoro(Ioc,
                [&]() -> Net::awaitable<void>
                {
                    Result = co_await Prism::Transport::UpgradeNativeTls(Prism::Transport::NativeTlsRequest{
                        std::static_pointer_cast<Prism::IoCarrier>(Raw), MakeTlsContext(),
                        Prism::Transport::Encrypted::DefaultHandshakeTimeout,
                        Prism::Testing::MakeTransportBytes()});
                });

        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::Success);
        ASSERT_NE(Result.Transport, nullptr);
        EXPECT_EQ(Raw->ReadsDone, 1U);

        std::array<std::byte, 1> Replayed{};
        Prism::IoResult ReplayResult;
        Prism::IoResult StickyResult;
        Prism::Testing::FixtureCloseReceipt CloseReceipt;
        RunCoro(Ioc,
                [&]() -> Net::awaitable<void>
                {
                    ReplayResult = co_await ReadReplayBytes(Result.Transport, Replayed);
                    std::array<std::byte, 1> AfterTerminal{};
                    StickyResult = co_await Result.Transport->ReadSome(AfterTerminal);
                    CloseReceipt = co_await Prism::Testing::CloseFixture(Result.Transport);
                });

        ASSERT_EQ(ReplayResult.Bytes, Replayed.size());
        EXPECT_EQ(ReplayResult.Failure.Native, std::make_error_code(std::errc::connection_reset));
        EXPECT_EQ(Replayed[0], std::byte{0x41});
        EXPECT_EQ(StickyResult.Bytes, 0U);
        EXPECT_EQ(StickyResult.Failure.Native, std::make_error_code(std::errc::connection_reset));
        EXPECT_EQ(Raw->ReadsDone, 1U);
        Prism::Testing::ExpectFixtureCloseReceipt(CloseReceipt);
    }

    /** @brief 验证双字节明文前缀与同时到达的读取错误均可回放。 */
    TEST(NativeTls, ReplaysTwoBytePlainPrefixWhenReadReturnsErrorWithBytes)
    {
        Net::io_context Ioc;
        auto Raw = std::make_shared<Prism::MockTrans>(Ioc.get_executor());
        Raw->ToRead = {0x16U, 0x01U, 0x42U};
        Raw->ReadErrorBytes = 2;
        Raw->SetReadError(std::make_error_code(std::errc::connection_reset));

        Prism::Transport::NativeTlsResult Result;
        RunCoro(Ioc,
                [&]() -> Net::awaitable<void>
                {
                    Result = co_await Prism::Transport::UpgradeNativeTls(Prism::Transport::NativeTlsRequest{
                        std::static_pointer_cast<Prism::IoCarrier>(Raw), MakeTlsContext(),
                        Prism::Transport::Encrypted::DefaultHandshakeTimeout,
                        Prism::Testing::MakeTransportBytes()});
                });

        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::Success);
        ASSERT_NE(Result.Transport, nullptr);
        EXPECT_EQ(Raw->ReadsDone, 1U);

        std::array<std::byte, 2> Replayed{};
        Prism::IoResult ReplayResult;
        Prism::IoResult StickyResult;
        Prism::Testing::FixtureCloseReceipt CloseReceipt;
        RunCoro(Ioc,
                [&]() -> Net::awaitable<void>
                {
                    ReplayResult = co_await ReadReplayBytes(Result.Transport, Replayed);
                    std::array<std::byte, 1> AfterTerminal{};
                    StickyResult = co_await Result.Transport->ReadSome(AfterTerminal);
                    CloseReceipt = co_await Prism::Testing::CloseFixture(Result.Transport);
                });

        ASSERT_EQ(ReplayResult.Bytes, Replayed.size());
        EXPECT_EQ(ReplayResult.Failure.Native, std::make_error_code(std::errc::connection_reset));
        EXPECT_EQ(Replayed[0], std::byte{0x16});
        EXPECT_EQ(Replayed[1], std::byte{0x01});
        EXPECT_EQ(StickyResult.Bytes, 0U);
        EXPECT_EQ(StickyResult.Failure.Native, std::make_error_code(std::errc::connection_reset));
        EXPECT_EQ(Raw->ReadsDone, 1U);
        Prism::Testing::ExpectFixtureCloseReceipt(CloseReceipt);
    }

    /** @brief 验证不完整 TLS 前缀遇到读取错误时返回终态。 */
    TEST(NativeTls, ReturnsTerminalCodeForIncompleteTlsPrefixAfterReadError)
    {
        Net::io_context Ioc;
        auto Raw = std::make_shared<Prism::MockTrans>(Ioc.get_executor());
        Raw->ToRead = {0x16U};
        Raw->ReadErrorBytes = 1;
        Raw->SetReadError(std::make_error_code(std::errc::connection_reset));

        Prism::Transport::NativeTlsResult Result;
        RunCoro(Ioc,
                [&]() -> Net::awaitable<void>
                {
                    Result = co_await Prism::Transport::UpgradeNativeTls(Prism::Transport::NativeTlsRequest{
                        std::static_pointer_cast<Prism::IoCarrier>(Raw), MakeTlsContext(),
                        Prism::Transport::Encrypted::DefaultHandshakeTimeout,
                        Prism::Testing::MakeTransportBytes()});
                });

        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::ConnectionReset);
        EXPECT_EQ(Result.Transport, nullptr);
        EXPECT_FALSE(Result.Attempted);
        EXPECT_TRUE(Raw->IsClosed());
    }

    /** @brief 并发签名测试使用的密钥数量。 */
    constexpr std::size_t KeyCount = 64;

    /** @brief 每个 RSA 签名输出的预期字节数。 */
    constexpr std::size_t SignatureSize = 256;

    /** @brief 保存每个测试密钥的签名状态、长度和输出。 */
    struct SigningResults final
    {
        /** @brief 每次 RSA_sign 的返回状态。 */
        std::array<int, KeyCount> Status{};
        /** @brief 每次签名输出的字节数。 */
        std::array<unsigned, KeyCount> Size{};
        /** @brief 每次签名输出的缓冲。 */
        std::array<std::array<std::uint8_t, SignatureSize>, KeyCount> Signatures{};
    };

    /** @brief 协调两个线程并发使用逐个加载的 RSA 密钥。 */
    struct SigningRun final
    {
        /** @brief 每轮同步两个签名线程。 */
        std::barrier<> Gate{2};
        /** @brief 按轮次保存的已加载密钥。 */
        std::vector<std::unique_ptr<RSA, decltype(&RSA_free)>> Keys;
        /** @brief 两个线程共用的待签名摘要。 */
        std::array<std::uint8_t, 32> Digest{};

        /**
         * @brief 对每个密钥同步开始一次签名并保存结果。
         * @param Result 当前线程独占的结果槽，须保持至线程退出。
         */
        auto Sign(SigningResults& Result)
            -> void
        {
            for (std::size_t Index = 0; Index < Keys.size(); ++Index)
            {
                Gate.arrive_and_wait();
                Result.Status[Index] =
                    RSA_sign(NID_sha256, Digest.data(), Digest.size(), Result.Signatures[Index].data(),
                             &Result.Size[Index], Keys[Index].get());
            }
        }
    };

    /** @brief 验证两个线程首次并发使用加载的 RSA 密钥时签名一致。 */
    TEST(NativeTls, ConcurrentFirstUseOfLoadedRsaKey)
    {
        std::unique_ptr<RSA, decltype(&RSA_free)> Original(RSA_new(), RSA_free);
        std::unique_ptr<BIGNUM, decltype(&BN_free)> Exponent(BN_new(), BN_free);
        ASSERT_NE(Original, nullptr);
        ASSERT_NE(Exponent, nullptr);
        ASSERT_EQ(BN_set_word(Exponent.get(), RSA_F4), 1);
        ASSERT_EQ(RSA_generate_key_ex(Original.get(), 2048, Exponent.get(), nullptr), 1);

        const auto EncodedSize = i2d_RSAPrivateKey(Original.get(), nullptr);
        ASSERT_GT(EncodedSize, 0);
        std::vector<std::uint8_t> Encoded(static_cast<std::size_t>(EncodedSize));
        auto* Output = Encoded.data();
        ASSERT_EQ(i2d_RSAPrivateKey(Original.get(), &Output), EncodedSize);

        SigningRun Run;
        Run.Keys.reserve(KeyCount);
        for (std::size_t Index = 0; Index < KeyCount; ++Index)
        {
            const auto* Input = Encoded.data();
            Run.Keys.emplace_back(d2i_RSAPrivateKey(nullptr, &Input, EncodedSize), RSA_free);
            ASSERT_NE(Run.Keys.back(), nullptr);
        }

        SigningResults First, Second;
        std::thread ThreadA(&SigningRun::Sign, &Run, std::ref(First));
        std::thread ThreadB(&SigningRun::Sign, &Run, std::ref(Second));
        ThreadA.join();
        ThreadB.join();
        for (std::size_t Index = 0; Index < KeyCount; ++Index)
        {
            EXPECT_EQ(First.Status[Index], 1);
            EXPECT_EQ(Second.Status[Index], 1);
            EXPECT_EQ(First.Size[Index], SignatureSize);
            EXPECT_EQ(Second.Size[Index], SignatureSize);
            EXPECT_EQ(First.Signatures[Index], Second.Signatures[Index]);
        }
    }
} // namespace
