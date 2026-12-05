/**
 * @file FlowBase.hpp
 * @brief 会话识别测试共用的载体、协程和会话夹具。
 */
#pragma once

#include <TestSupport/Prism/ProvBind.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
/**
 * @brief Session 的配置化候选与直接接入分派测试
 */

#include <gtest/gtest.h>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <openssl/bio.h>
#include <openssl/ssl.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <filesystem>
#include <functional>
#include <limits>
#include <memory>
#include <span>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include <Prism/Foundation/Utility/Diagnose/Facade.hpp>
#include <Prism/Composition/Recognition/CandFact.hpp>
#include <Prism/Protocols/Vless/Ingress.hpp>
#include <Prism/Protocols/Trojan/IngressFac.hpp>
#include <Prism/Protocols/Vmess/IngressFac.hpp>
#include <Prism/Composition/Recognition/ProfBuild.hpp>
#include <Prism/Account/Account.hpp>
#include <Prism/Account/AuthPort.hpp>
#include <Prism/Foundation/Utility/Crypto/Base64.hpp>
#include <Prism/Protocols/Common/ExactIo.hpp>
#include <Prism/Protocols/Shadowsocks2022/Ss2022.hpp>
#include <Prism/Protocols/Socks5/Socks5.hpp>
#include <Prism/Protocols/Trojan/Trojan.hpp>
#include <Prism/Protocols/Vless/Vless.hpp>
#include <Prism/Protocols/Vmess/Vmess.hpp>
#include <Prism/Runtime/Session.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <TestSupport/Fixtures/RunHelp.hpp>
#include <TestSupport/Fixtures/StreamFact.hpp>
#include <TestSupport/Prism/MockTrans.hpp>
#include <TestSupport/Prism/ProvBind.hpp>
#include <TestSupport/Fixtures/RecogWire.hpp>

namespace
{

    namespace Net = boost::asio;
    namespace Ssl = Net::ssl;
    namespace Core = Prism::Recognition;
    namespace Composition = Prism::Composition::Recognition;
    /** @brief 传递会话完成码的异步通知通道。 */
    using CodeChannel = Net::experimental::channel<void(boost::system::error_code, Prism::Fault::Code)>;
    /**
     * @brief 使用入站载体运行测试客户端的异步流程。
     * @param 1 按值传入的共享客户端载体。
     * @return 流程完成后返回结果或失败。
     */
    using ClientFlow =
        std::function<Net::awaitable<std::expected<void, Prism::Fault::Failure>>(Prism::SharedIoCarrier)>;

    /** @brief 记录会话识别流程的结果和解析器调用次数。 */
    struct ProfileFlowResult
    {
        /** @brief 会话流程返回的状态码。 */
        Prism::Fault::Code SessionCode{Prism::Fault::Code::Success};
        /** @brief 客户端流程报告的失败。 */
        Prism::Fault::Failure ClientFailure{};
        /** @brief 候选解析器的调用次数。 */
        std::size_t ResolverCalls{0};
    };

    /** @brief 持有等待会话测试完成所需的通道、载体和异常状态。 */
    struct SessionWaitRequest
    {
        /** @brief 接收会话完成码的通道。 */
        std::shared_ptr<CodeChannel> Done;
        /** @brief 超时后请求关闭的客户端端点。 */
        std::shared_ptr<Prism::MemStream> Client;
        /** @brief 超时后请求关闭的入站端点。 */
        std::shared_ptr<Prism::MemStream> Inbound;
        /** @brief 夹具共享的首异常槽；当前等待函数不读取。 */
        std::shared_ptr<std::exception_ptr> Failure;
    };

    /** @brief 记录原生 TLS 探测测试的完成、回落和错误状态。 */
    struct SessionNativeTlsProbeResult final
    {
        /** @brief 首个等待中通知分支是否先于看门狗返回。 */
        bool CompletedBeforeWatchdog{false};
        /** @brief 通知分支是否在两轮等待中返回。 */
        bool SessionCompleted{false};
        /** @brief 是否观察到 mock 载体上的回落写入。 */
        bool FallbackWriteObserved{false};
        /** @brief 通知分支保存的会话结果码。 */
        Prism::Fault::Code Code{Prism::Fault::Code::GenericError};
    };

    /** @brief 持有原生 TLS 探测测试所需的会话、载体和通知资源。 */
    struct SessionNativeTlsProbeRequest final
    {
        /** @brief 运行会话及看门狗的执行器。 */
        Net::any_io_executor Executor;
        /** @brief 探测使用的共享会话。 */
        std::shared_ptr<Prism::Runtime::Session> Session;
        /** @brief 提供输入和观察写入的 mock 载体。 */
        std::shared_ptr<Prism::MockTrans> Raw;
        /** @brief 接收会话完成码的通道。 */
        std::shared_ptr<CodeChannel> Done;
        /** @brief 接收探测结果的共享状态。 */
        std::shared_ptr<SessionNativeTlsProbeResult> Result;
    };

    /**
     * @brief 借助 TLS 客户端生成测试 ClientHello。
     * @return 生成的握手字节；初始化或读取失败时返回空向量。
     */
    auto MakeTls13ClientHello()
        -> std::vector<std::uint8_t>
    {
        std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ClientContext(SSL_CTX_new(TLS_client_method()),
                                                                        &SSL_CTX_free);
        if (!ClientContext || SSL_CTX_set_min_proto_version(ClientContext.get(), TLS1_3_VERSION) != 1 ||
            SSL_CTX_set_max_proto_version(ClientContext.get(), TLS1_3_VERSION) != 1)
        {
            return {};
        }

        std::unique_ptr<SSL, decltype(&SSL_free)> Client(SSL_new(ClientContext.get()), &SSL_free);
        auto* ReadBio = BIO_new(BIO_s_mem());
        auto* WriteBio = BIO_new(BIO_s_mem());
        if (!Client || !ReadBio || !WriteBio)
        {
            BIO_free(ReadBio);
            BIO_free(WriteBio);
            return {};
        }
        SSL_set_bio(Client.get(), ReadBio, WriteBio);
        if (SSL_set_tlsext_host_name(Client.get(), "example.com") != 1)
        {
            return {};
        }
        SSL_set_connect_state(Client.get());
        const auto HandshakeResult = SSL_do_handshake(Client.get());
        if (HandshakeResult == 1 || SSL_get_error(Client.get(), HandshakeResult) != SSL_ERROR_WANT_READ)
        {
            return {};
        }

        const auto Pending = BIO_ctrl_pending(WriteBio);
        if (Pending <= 0 || Pending > std::numeric_limits<int>::max())
        {
            return {};
        }
        std::vector<std::uint8_t> ClientHello(static_cast<std::size_t>(Pending));
        const auto Read = BIO_read(WriteBio, ClientHello.data(), static_cast<int>(ClientHello.size()));
        if (Read < 0 || static_cast<std::size_t>(Read) != ClientHello.size())
        {
            return {};
        }
        return ClientHello;
    }

    /**
     * @brief 加载测试证书和私钥创建服务端 TLS 上下文。
     * @return 新建的共享 TLS 上下文；加载失败时异常传播。
     */
    auto MakeSessionNativeTlsContext()
        -> std::shared_ptr<Ssl::context>
    {
        auto Context = std::make_shared<Ssl::context>(Ssl::context::tls_server);
        const auto Repository = std::filesystem::path(PRISM_TEST_REPO_ROOT);
        Context->use_certificate_chain_file((Repository / "cert.pem").string());
        Context->use_private_key_file((Repository / "key.pem").string(), Ssl::context::pem);
        return Context;
    }

    /**
     * @brief 有界等待已排队的回落写进入 mock 载体。
     * @param Executor 驱动轮询定时器的执行器。
     * @param Raw 调用方持有的载体句柄，须保持至协程结束。
     * @param Timeout 最长等待时长。
     * @return 观察到写入为 true，超时为 false；定时等待错误以异常传播。
     */
    auto WaitForSessionNativeTlsWrite(Net::any_io_executor Executor,
                                      const std::shared_ptr<Prism::MockTrans>& Raw,
                                      std::chrono::steady_clock::duration Timeout)
        -> Net::awaitable<bool>
    {
        const auto Deadline = std::chrono::steady_clock::now() + Timeout;
        Net::steady_timer Poll(Executor);
        while (Raw->Written.empty())
        {
            if (std::chrono::steady_clock::now() >= Deadline)
            {
                co_return false;
            }
            Poll.expires_after(std::chrono::milliseconds(1));
            co_await Poll.async_wait(Net::use_awaitable);
        }
        co_return true;
    }

    /**
     * @brief 运行会话并用看门狗观察原生 TLS 探测。
     * @param Request 按值接收的会话、载体和结果状态。
     * @return 观察完成或两轮看门狗等待结束；异步异常可传播。
     * @note 超时返回不保证会话退出；调用方须保活会话直至其完成。
     */
    auto RunSessionNativeTlsProbe(SessionNativeTlsProbeRequest Request)
        -> Net::awaitable<void>
    {
        Net::co_spawn(Request.Executor,
                      Request.Session->Run(std::static_pointer_cast<Prism::IoCarrier>(Request.Raw)),
                      [Done = Request.Done](std::exception_ptr Failure, Prism::Fault::Failure Result)
                      {
                          if (Failure)
                          {
                              (void)Done->try_send(boost::system::error_code{}, Prism::Fault::Code::IoError);
                              return;
                          }
                          (void)Done->try_send(boost::system::error_code{}, Result.Code);
                      });

        Net::steady_timer Watchdog(Request.Executor);
        Watchdog.expires_after(std::chrono::milliseconds(250));
        boost::system::error_code Error;
        using Net::experimental::awaitable_operators::operator||;
        const auto Race =
            co_await (Request.Done->async_receive(Net::redirect_error(Net::use_awaitable, Error)) ||
                      Watchdog.async_wait(Net::use_awaitable));
        if (Race.index() == 0U)
        {
            Request.Result->CompletedBeforeWatchdog = true;
            Request.Result->SessionCompleted = true;
            Request.Result->Code = std::get<0>(Race);
            Request.Result->FallbackWriteObserved =
                co_await WaitForSessionNativeTlsWrite(Request.Executor, Request.Raw, std::chrono::seconds(1));
            co_return;
        }

        Request.Raw->SetReadError(std::make_error_code(std::errc::connection_reset));
        Net::steady_timer DrainWatchdog(Request.Executor);
        DrainWatchdog.expires_after(std::chrono::seconds(2));
        const auto DrainRace =
            co_await (Request.Done->async_receive(Net::redirect_error(Net::use_awaitable, Error)) ||
                      DrainWatchdog.async_wait(Net::use_awaitable));
        if (DrainRace.index() == 0U)
        {
            Request.Result->SessionCompleted = true;
            Request.Result->Code = std::get<0>(DrainRace);
        }
    }

    /**
     * @brief 记录一次入站接收并移交载体。
     * @param Calls 按值保活的调用计数器。
     * @param Input 按值接收的入站数据。
     * @return 返回包含入站流载体的数据面。
     */
    auto CountSessionNativeTlsAccept(std::shared_ptr<std::size_t> Calls,
                                     Prism::Contract::StreamAcceptInput Input)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>
    {
        ++*Calls;
        Prism::Contract::ProtocolDataPlane Plane;
        Plane.Root = Prism::Contract::StreamDataPlane{std::move(Input.Inbound)};
        co_return Plane;
    }

    /**
     * @brief 有界等待会话通知，超时后请求关闭两端再等待一秒。
     * @param Request 按值接收的通知通道和端点。
     * @return 收到通知分支时返回 true 和结果码；再次超时返回 false 和 Timeout。
     * @note 超时结果不证明会话已经退出。
     */
    auto WaitForSession(SessionWaitRequest Request)
        -> Net::awaitable<std::pair<bool, Prism::Fault::Code>>
    {
        using Net::experimental::awaitable_operators::operator||;
        const auto Executor = co_await Net::this_coro::executor;
        Net::steady_timer Watchdog(Executor);
        Watchdog.expires_after(std::chrono::seconds(5));
        boost::system::error_code DoneError;
        auto Completion =
            co_await (Request.Done->async_receive(Net::redirect_error(Net::use_awaitable, DoneError)) ||
                      Watchdog.async_wait(Net::use_awaitable));
        if (Completion.index() == 0U)
        {
            co_return std::pair{true, std::get<0>(Completion)};
        }

        (void)Request.Client->Close();
        (void)Request.Inbound->Close();
        Watchdog.expires_after(std::chrono::seconds(1));
        auto Grace =
            co_await (Request.Done->async_receive(Net::redirect_error(Net::use_awaitable, DoneError)) ||
                      Watchdog.async_wait(Net::use_awaitable));
        if (Grace.index() == 0U)
        {
            co_return std::pair{true, std::get<0>(Grace)};
        }
        co_return std::pair{false, Prism::Fault::Code::Timeout};
    }

    /** @brief 拥有识别场景的双方端点、会话完成通知和首异常。 */
    struct ProfileSessionOwner final : std::enable_shared_from_this<ProfileSessionOwner>
    {
        /**
         * @brief 创建带内存流两端和通知通道的夹具。
         * @param ExecutorValue 各端点和通道使用的执行器。
         */
        explicit ProfileSessionOwner(Net::any_io_executor ExecutorValue)
            : Executor(std::move(ExecutorValue)), Done(std::make_shared<CodeChannel>(Executor, 1)),
              Failure(std::make_shared<std::exception_ptr>())
        {
            auto [Writer, Reader] = Prism::MakeMemoryPair(Executor);
            Client = std::make_shared<Prism::MemStream>(std::move(Writer));
            Inbound = std::make_shared<Prism::MemStream>(std::move(Reader));
        }

        /**
         * @brief 启动会话并由完成回调保活本夹具。
         * @param Options 按值移交的会话选项。
         */
        auto Start(Prism::Runtime::SessionOptions Options)
            -> void
        {
            const auto Self = shared_from_this();
            Net::co_spawn(Executor, RunSession(std::move(Options)),
                          [Self](std::exception_ptr Error) { Self->Complete(std::move(Error)); });
            Started = true;
        }

        /**
         * @brief 运行会话并保存结果码。
         * @param Options 按值移交的会话选项。
         * @return 等待 Session.Run 返回并保存其结果；异常由完成回调接收。
         */
        auto RunSession(Prism::Runtime::SessionOptions Options)
            -> Net::awaitable<void>
        {
            Prism::Runtime::Session Session(std::move(Options));
            SessionCode = (co_await Session.Run(Inbound)).Code;
        }

        /**
         * @brief 记录首异常并发送会话完成通知。
         * @param Error 会话协程异常；为空表示协程正常返回。
         */
        auto Complete(std::exception_ptr Error)
            -> void
        {
            if (Error && !*Failure)
                *Failure = std::move(Error);
            if (*Failure)
                SessionCode = Prism::Fault::Code::IoError;
            (void)Done->try_send(boost::system::error_code{}, SessionCode);
        }

        /** @brief 两个端点分别尝试关闭；一次关闭异常不跳过另一个端点。 */
        auto ClosePeers() noexcept
            -> void
        {
            try
            {
                (void)Client->Close();
            }
            catch (...)
            {
                if (!*Failure)
                    *Failure = std::current_exception();
            }
            try
            {
                (void)Inbound->Close();
            }
            catch (...)
            {
                if (!*Failure)
                    *Failure = std::current_exception();
            }
        }

        /**
         * @brief 有界观察会话完成通知。
         * @return 未启动时返回当前结果；否则等待通知或超时后返回结果码。
         * @note 超时会触发测试断言，但不证明会话已经退出。
         */
        auto Join()
            -> Net::awaitable<Prism::Fault::Code>
        {
            if (!Started)
                co_return SessionCode;
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            const auto Result = co_await WaitForSession({Done, Client, Inbound, Failure});
            EXPECT_TRUE(Result.first);
            EXPECT_FALSE(*Failure);
            co_return Result.second;
        }

        /**
         * @brief 运行会话和客户端流程并请求关闭两端。
         * @param Options 按值移交的会话选项。
         * @param Flow 按值移交的客户端异步流程。
         * @return 等待客户端和有界会话观察后返回结果；捕获的首异常重新抛出。
         * @note 调用方须保活本夹具至协程结束；超时不证明会话退出。
         */
        auto RunProfile(Prism::Runtime::SessionOptions Options, ClientFlow Flow)
            -> Net::awaitable<ProfileFlowResult>
        {
            ProfileFlowResult Result;
            std::exception_ptr FirstFailure;
            try
            {
                Start(std::move(Options));
                const auto ClientResult = co_await Flow(Client);
                if (!ClientResult)
                {
                    Result.ClientFailure = ClientResult.error();
                }
            }
            catch (...)
            {
                FirstFailure = std::current_exception();
            }
            try
            {
                (void)Client->Close();
            }
            catch (...)
            {
                if (!FirstFailure)
                    FirstFailure = std::current_exception();
            }
            if (FirstFailure)
                ClosePeers();
            try
            {
                Result.SessionCode = co_await Join();
            }
            catch (...)
            {
                if (!FirstFailure)
                    FirstFailure = std::current_exception();
            }
            ClosePeers();
            if (FirstFailure)
                std::rethrow_exception(FirstFailure);
            co_return Result;
        }

        /**
         * @brief 发送 HTTP 测试请求并按需检查响应。
         * @param ExpectResponse 是否读取并检查包含 200 的响应。
         * @return 等待相应读写结束；断言记录读写结果。
         */
        auto ExchangeHttp(bool ExpectResponse)
            -> Net::awaitable<void>
        {
            const auto Request = Prism::Testing::RecognitionWire::MakeHttp();
            const auto Written = co_await Client->WriteExact(std::span<const std::byte>{Request});
            EXPECT_FALSE(Written.Failure.Failed());
            EXPECT_EQ(Written.Bytes, Request.size());
            if (ExpectResponse)
            {
                std::array<std::byte, 128> Reply{};
                const auto Read = co_await Client->ReadSome(std::span<std::byte>{Reply});
                EXPECT_FALSE(Read.Failure.Failed());
                EXPECT_NE(
                    std::string_view(reinterpret_cast<const char*>(Reply.data()), Read.Bytes).find("200"),
                    std::string_view::npos);
            }
        }

        /**
         * @brief 运行会话和 HTTP 交换，再请求关闭两端。
         * @param Options 按值移交的会话选项。
         * @param ExpectResponse 是否检查响应。
         * @return 有界观察会话后返回结果码；捕获的首异常重新抛出。
         * @note 调用方须保活本夹具至协程结束；超时不证明会话退出。
         */
        auto RunHttp(Prism::Runtime::SessionOptions Options, bool ExpectResponse)
            -> Net::awaitable<Prism::Fault::Code>
        {
            std::exception_ptr FirstFailure;
            try
            {
                Start(std::move(Options));
                co_await ExchangeHttp(ExpectResponse);
            }
            catch (...)
            {
                FirstFailure = std::current_exception();
            }
            if (FirstFailure)
                ClosePeers();
            auto Result = Prism::Fault::Code::Success;
            try
            {
                Result = co_await Join();
            }
            catch (...)
            {
                if (!FirstFailure)
                    FirstFailure = std::current_exception();
            }
            ClosePeers();
            if (FirstFailure)
                std::rethrow_exception(FirstFailure);
            co_return Result;
        }

        /** @brief 会话和完成通知使用的执行器。 */
        Net::any_io_executor Executor;
        /** @brief 客户端一侧的内存流。 */
        std::shared_ptr<Prism::MemStream> Client;
        /** @brief 会话入站一侧的内存流。 */
        std::shared_ptr<Prism::MemStream> Inbound;
        /** @brief 交付会话结果码的通道。 */
        std::shared_ptr<CodeChannel> Done;
        /** @brief 保存首个会话或端点关闭异常。 */
        std::shared_ptr<std::exception_ptr> Failure;
        /** @brief 最近保存的会话结果码。 */
        Prism::Fault::Code SessionCode{Prism::Fault::Code::IoError};
        /** @brief 会话协程是否已启动。 */
        bool Started{false};
    };

    /**
     * @brief 驱动夹具任务并运行事件循环。
     * @param Io 用于驱动任务的事件循环。
     * @param Operation 按值移交的异步操作。
     * @note 事件循环返回后重新抛出操作异常。
     */
    auto DriveSessionOperation(Net::io_context& Io, Net::awaitable<void> Operation)
        -> void
    {
        std::exception_ptr Failure;
        Net::co_spawn(Io, std::move(Operation),
                      [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        if (Failure)
            std::rethrow_exception(Failure);
    }

} // namespace
