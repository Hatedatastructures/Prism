/** @file LayerFix.hpp @brief TLS 层场景、结果和回环夹具。 */
#pragma once

#include <Prism/Network/Transport/Relay/Session.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Network/Transport/Stream/Connector.hpp>
#include <Prism/Network/Transport/Stream/PreviewIo.hpp>
#include <Prism/Network/Transport/TlsStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/ssl/context.hpp>
#include <gtest/gtest.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <exception>
#include <filesystem>
#include <iostream>
#include <memory>
#include <span>
#include <stdexcept>
#include <system_error>
#include <TestSupport/Fixtures/Wire/Transport.hpp>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

#include "../Session/TlsProbe.hpp"

namespace
{
    namespace Net = boost::asio;
    using Net::experimental::awaitable_operators::operator&&;

    /** @brief 单个 TLS 场景的期限。 */
    constexpr auto ScenarioDeadline = std::chrono::seconds(10);

    /** @brief 握手时从底层预读的 ClientHello 字节数。 */
    constexpr std::size_t ClientHelloPrefixBytes = 6;

    /** @brief ClientHello 预读前缀中交给外层的字节数。 */
    constexpr std::size_t OuterPrefixBytes = 2;

    /** @brief TLS 记录头的字节数。 */
    constexpr std::size_t TlsRecordHeaderBytes = 5;

    /** @brief 双向传输的重复轮数。 */
    constexpr std::size_t DuplexRounds = 32;

    /** @brief 用于触发背压的写入载荷字节数。 */
    constexpr std::size_t BackpressureBytes = 64U * 1024U * 1024U;

    /** @brief 用于核验底层套接字数据是否保留的字节。 */
    constexpr std::array SocketBytes{std::byte{'E'}, std::byte{'F'}};

    /** @brief 服务端双向写入使用的明文。 */
    constexpr std::array WriteBytes{std::byte{'G'}, std::byte{'H'}};

    /** @brief 客户端发出并由服务端校验的明文。 */
    constexpr std::array ExpectedBytes{std::byte{'A'}, std::byte{'B'}, std::byte{'C'}, std::byte{'D'},
        std::byte{'E'}, std::byte{'F'}};

    /** @brief 指定 TLS 层和载体装饰链的测试场景。 */
    enum class ScenarioKind
    {
        /** @brief 在嵌套预读层上握手和读取。 */
        NestedPrefix,

        /** @brief 验证预读密文之后的粘滞终态。 */
        TerminalPrefix,

        /** @brief 在不透明装饰器上执行双向传输。 */
        OpaqueDecorator,

        /** @brief 验证嵌套预读场景的直接操作租约。 */
        DirectNestedPrefix,

        /** @brief 验证嵌套预读场景的真实写入背压。 */
        DirectNestedBackpressure,

        /** @brief 验证不透明装饰器不会被直接操作绕过。 */
        DirectOpaqueDecorator
    };

    /** @brief 持有服务端和对端测试 socket。 */
    struct SocketPair final
    {
        /** @brief 回环连接的服务端套接字。 */
        Net::ip::tcp::socket Server;

        /** @brief 回环连接的对端套接字。 */
        Net::ip::tcp::socket Peer;
    };

    /** @brief 保存 TLS 层场景的数据、错误和资源观察值。 */
    struct ScenarioResult final
    {
        /** @brief 服务端读取的明文。 */
        std::array<std::byte, ExpectedBytes.size()> Data{};

        /** @brief 服务端读取的明文字节数。 */
        std::size_t Bytes{0};

        /** @brief 首次明文读取的原生错误。 */
        boost::system::error_code Error;

        /** @brief 后续读取观察到的粘滞终态。 */
        boost::system::error_code StickyError;

        /** @brief 粘滞终态读取交付的字节数。 */
        std::size_t StickyBytes{0};

        /** @brief 读取预览终态后底层套接字的哨兵字节是否保留。 */
        bool SocketBytesPreserved{false};

        /** @brief 不透明装饰器观察到的读取次数。 */
        std::size_t DecoratorReads{0};

        /** @brief 不透明装饰器观察到的写入次数。 */
        std::size_t DecoratorWrites{0};

        /** @brief 双向写入各轮收到的明文是否匹配。 */
        bool WrittenBytesMatch{false};

        /** @brief 客户端 TLS 验证结果是否为 X509_V_OK。 */
        bool TlsVerified{false};

        /** @brief 场景期限是否已到期。 */
        bool TimedOut{false};

        /** @brief 业务与清理结束后场景是否标记完成。 */
        bool Completed{false};

        /** @brief 是否已检查直接操作租约。 */
        bool DirectLeaseProbed{false};

        /** @brief 检查时底层套接字是否无法移出。 */
        bool DirectLeaseHeld{false};

        /** @brief 背压测试的收发缓冲设置是否均成功。 */
        bool SocketBuffersConfigured{false};

        /** @brief 背压写入前是否没有活动直接操作。 */
        bool DirectIdleBeforeWrite{false};

        /** @brief 是否观察到在途写入和活动直接操作同时存在。 */
        bool PendingWriteObserved{false};

        /** @brief 观察到在途写入时已完成字节数是否为零。 */
        bool PendingWriteZeroBytes{false};

        /** @brief 为解除背压而发起的取消或对端关闭是否被接受。 */
        bool BackpressureReleased{false};

        /** @brief 背压写入的完成回调是否已执行。 */
        bool WriteCompletionObserved{false};

        /** @brief 按测试条件判断的背压写入取消结果。 */
        bool WriteCanceled{false};

        /** @brief 背压写入完成后直接操作是否已释放。 */
        bool DirectOperationReleased{false};

        /** @brief 背压写入完成看门狗是否超时。 */
        bool CompletionTimedOut{false};

        /** @brief 服务端与对端 TLS 活动是否均已排空。 */
        bool Drained{false};

        /** @brief 背压写入完成回调交付的字节数。 */
        std::size_t WriteCompletedBytes{0};

        /** @brief 背压写入完成回调交付的原生错误。 */
        boost::system::error_code WriteCompletionError;

        /** @brief 不透明装饰器观察到的中继流获取次数。 */
        std::size_t RelayAcquisitions{0};
    };

    /**
     * @brief 同步建立一对回环 TCP 套接字。
     * @param Executor 两端连接使用的执行器。
     * @return 已连接的服务端和对端套接字；连接失败时抛出异常。
     */
    [[nodiscard]] auto ConnectLoopback(Net::any_io_executor Executor)
        -> SocketPair
    {
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket Peer(Executor);
        Peer.connect(Acceptor.local_endpoint());
        return {Acceptor.accept(), std::move(Peer)};
    }

    /**
     * @brief 创建预读层并复制非空前缀。
     * @param Inner 同步借用的下层共享载体句柄。
     * @param Input 前缀、字节池及终态；前缀在调用期间有效。
     * @return 创建得到的载体；创建失败时抛出异常。
     */
    [[nodiscard]] auto AddPreview(const Prism::SharedIoTransport& Inner, Prism::Transport::PrefixInput Input)
        -> Prism::SharedIoTransport
    {
        auto Result = Prism::Transport::PreviewIo::Create(Inner, std::move(Input));
        if (!Result)
            throw std::runtime_error("TLS scenario could not allocate its preview");
        return std::move(*Result);
    }

    /** @brief 保留真实上下文、socket、TLS facade 和所有预读 owner 到关闭及 Drain 完成。 */
    class LayerFix final
    {
    public:
        /**
         * @brief 创建 TLS 场景的上下文、回环载体及对端流。
         * @param Context 借用的事件循环，须保持有效直至夹具及其回调结束。
         * @param Kind 指定载体装饰链和测试场景。
         * @param Executor 驱动回环端点的执行器。
         */
        LayerFix(Net::io_context& Context, ScenarioKind Kind, Net::any_io_executor Executor)
            : Context_(Context), Kind_(Kind), ServerContext_(Net::ssl::context::tls_server),
              PeerContext_(Net::ssl::context::tls_client), Deadline_(Context, ScenarioDeadline)
        {
            const auto Repository = std::filesystem::path{PRISM_TEST_REPO_ROOT};
            const auto Certificate = (Repository / "cert.pem").generic_string();
            ServerContext_.use_certificate_chain_file(Certificate);
            ServerContext_.use_private_key_file((Repository / "key.pem").generic_string(),
                Net::ssl::context::pem);
            PeerContext_.load_verify_file(Certificate);
            PeerContext_.set_verify_mode(Net::ssl::verify_peer);
            auto Pair = ConnectLoopback(std::move(Executor));
            ServerSocket_ = std::make_shared<Prism::Transport::Reliable>(std::move(Pair.Server));
            PeerSocket_ = std::make_shared<Prism::Transport::Reliable>(std::move(Pair.Peer));
            Peer_ = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(PeerSocket_),
                PeerContext_);
            if (SSL_set1_host(Peer_->native_handle(), "localhost") != 1)
                throw std::runtime_error("TLS scenario could not set hostname verification");
        }

        /**
         * @brief 注册超时回调，超时后记录状态并请求关闭两端 socket。
         * @param Result 借用的场景结果，须保持有效直至计时器回调结束。
         */
        auto ArmDeadline(ScenarioResult& Result)
            -> void
        {
            Deadline_.async_wait(
                [Server = ServerSocket_, Peer = PeerSocket_, &Result](const boost::system::error_code& Error)
                {
                    if (Error)
                        return;
                    Result.TimedOut = true;
                    (void)Server->Cancel();
                    (void)Server->Close();
                    (void)Peer->Cancel();
                    (void)Peer->Close();
                });
        }

        /**
         * @brief 并发执行两端 TLS 握手并记录对端验证结果。
         * @param[out] Result 借用的结果，须保持有效直至任务完成。
         * @return 等待结束表示握手及验证结果记录完成；握手失败时抛出异常。
         */
        auto Handshake(ScenarioResult& Result)
            -> Net::awaitable<void>
        {
            co_await (Peer_->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable) &&
                HandshakeServer());
            Result.TlsVerified = SSL_get_verify_result(Peer_->native_handle()) == X509_V_OK;
        }

        /**
         * @brief 由对端发送明文并在服务端读取。
         * @param[out] Result 接收字节数、内容和读取错误，须保持有效直至任务完成。
         * @return 等待结束表示发送和读取尝试完成；发送异常向调用方传播。
         */
        auto ReadPayload(ScenarioResult& Result)
            -> Net::awaitable<void>
        {
            co_await Net::async_write(*Peer_, Net::buffer(ExpectedBytes), Net::use_awaitable);
            Result.Bytes = co_await Net::async_read(*Server_, Net::buffer(Result.Data),
                Net::redirect_error(Net::use_awaitable, Result.Error));
        }

        /**
         * @brief 并发执行多轮读写并记录装饰器调用次数。
         * @param[in,out] Result 借用的场景结果，须保持有效直至任务完成。
         * @return 等待结束表示双向传输及观察值记录完成；异步失败时抛出异常。
         */
        auto Duplex(ScenarioResult& Result)
            -> Net::awaitable<void>
        {
            co_await (ReadDuplex(Result) && WriteDuplex(Result));
            if (Observed_)
            {
                Result.DecoratorReads = Observed_->Reads();
                Result.DecoratorWrites = Observed_->Writes();
                Result.RelayAcquisitions = Observed_->RelayAcquisitions();
            }
        }

        /**
         * @brief 验证密文预读后的粘滞终态和底层套接字数据。
         * @param[out] Result 接收读取及终态观察值，须保持有效直至任务完成。
         * @return 等待结束表示读取及底层数据检查完成；准备或异步失败时抛出异常。
         */
        auto ReadTerminal(ScenarioResult& Result)
            -> Net::awaitable<void>
        {
            co_await Net::async_write(*Peer_, Net::buffer(ExpectedBytes), Net::use_awaitable);
            auto Ciphertext = co_await CaptureRecord();
            const boost::system::error_code Reset = Net::error::connection_reset;
            Inner_ = AddPreview(ServerSocket_,
                {Ciphertext, Prism::Testing::MakeTransportBytes(),
                    Prism::Fault::FromNative(static_cast<std::error_code>(Reset))});
            Server_->next_layer() = Prism::Transport::Connector(Inner_);
            const auto Sentinel = co_await PeerSocket_->WriteExact(SocketBytes);
            if (Sentinel.Bytes != SocketBytes.size() || Sentinel.Failure.Failed())
                throw std::runtime_error("TLS scenario could not write its socket sentinel");
            Result.Bytes = co_await Server_->async_read_some(Net::buffer(Result.Data),
                Net::redirect_error(Net::use_awaitable, Result.Error));
            std::array<std::byte, 1> Extra{};
            Result.StickyBytes = co_await Server_->async_read_some(Net::buffer(Extra),
                Net::redirect_error(Net::use_awaitable, Result.StickyError));
            std::array<std::byte, SocketBytes.size()> Pending{};
            const auto Raw = co_await ServerSocket_->ReadExact(Pending);
            Result.SocketBytesPreserved =
                Raw.Bytes == Pending.size() && Raw.Failure.Succeeded() && Pending == SocketBytes;
        }

        /**
         * @brief 在指定场景检查直接租约是否阻止移出套接字。
         * @param[out] Result 接收是否检查及租约观察结果。
         */
        auto ProbeDirectLease(ScenarioResult& Result)
            -> void
        {
            if (Kind_ != ScenarioKind::DirectNestedPrefix)
                return;
            Result.DirectLeaseProbed = true;
            Result.DirectLeaseHeld = !ServerSocket_->ReleaseSocket().has_value();
        }

        /**
         * @brief 真实 TLS 写形成背压时，观察叶载体预约与未完成写同时存在。
         * @param[in,out] Result 接收背压、取消和完成观察，须保持有效直至回调结束。
         * @return 等待结束表示写入回调已执行且直接操作已释放，观察结果已记录。
         */
        auto BackpressuredWrite(ScenarioResult& Result)
            -> Net::awaitable<void>
        {
            /** @brief 保存背压写入的载荷、结果和完成状态。 */
            struct WriteState final
            {
                /** @brief 保持有效直至写入回调结束的载荷。 */
                std::vector<std::byte> Payload;

                /** @brief 写入回调交付的原生错误。 */
                boost::system::error_code Error;

                /** @brief 写入回调交付的字节数。 */
                std::size_t Bytes{0};

                /** @brief 写入完成回调是否已执行。 */
                bool Completed{false};
            };

            auto State = std::make_shared<WriteState>();
            State->Payload.assign(BackpressureBytes, std::byte{0x5a});
            boost::system::error_code SendBufferError;
            boost::system::error_code ReceiveBufferError;
            ServerSocket_->NativeSocket().set_option(Net::socket_base::send_buffer_size(4096),
                SendBufferError);
            PeerSocket_->NativeSocket().set_option(Net::socket_base::receive_buffer_size(4096),
                ReceiveBufferError);
            Result.SocketBuffersConfigured = !SendBufferError && !ReceiveBufferError;

            Net::steady_timer CompletionGuard(Context_);
            CompletionGuard.expires_after(std::chrono::seconds(5));
            CompletionGuard.async_wait([this, &Result](const boost::system::error_code& Error)
                { OnBackpressureWatchdog(Result, Error); });

            Result.DirectIdleBeforeWrite = !ServerSocket_->HasActiveDirectOperation();
            Net::async_write(*Server_, Net::buffer(State->Payload),
                [State](const boost::system::error_code& Error, const std::size_t Bytes)
                {
                    State->Error = Error;
                    State->Bytes = Bytes;
                    State->Completed = true;
                });
            while (!State->Completed && !Result.TimedOut)
            {
                if (!State->Completed && ServerSocket_->HasActiveDirectOperation())
                {
                    Result.PendingWriteObserved = true;
                    Result.PendingWriteZeroBytes = State->Bytes == 0;
                    break;
                }
                co_await Net::post(Server_->get_executor(), Net::use_awaitable);
            }
            if (Result.PendingWriteObserved || Result.TimedOut)
            {
                const auto Cancel = ServerSocket_->Cancel();
                const auto PeerClose = PeerSocket_->Close();
                Result.BackpressureReleased = Cancel.has_value() || PeerClose.has_value();
            }
            while (!State->Completed || ServerSocket_->HasActiveDirectOperation())
                co_await Net::post(Server_->get_executor(), Net::use_awaitable);
            (void)CompletionGuard.cancel();

            Result.WriteCompletionObserved = State->Completed;
            Result.WriteCompletedBytes = State->Bytes;
            Result.WriteCompletionError = State->Error;
            Result.WriteCanceled = State->Completed && Result.PendingWriteZeroBytes &&
                (static_cast<bool>(State->Error) || State->Bytes < BackpressureBytes);
            Result.DirectOperationReleased = !ServerSocket_->HasActiveDirectOperation();
        }

        /**
         * @brief 关闭场景载体、排空 TLS 活动并取消期限计时。
         * @param[out] Result 接收活动排空结果，须保持有效直至任务完成。
         * @return 等待结束表示关闭回执及两端活动排空结果已检查。
         */
        auto Close(ScenarioResult& Result)
            -> Net::awaitable<void>
        {
            for (const auto& Carrier : {Outer_, Inner_, Prism::SharedIoTransport(Observed_),
                     Prism::SharedIoTransport(ServerSocket_), Prism::SharedIoTransport(PeerSocket_)})
                if (Carrier)
                    Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Carrier));
            if (Server_)
            {
                const auto Drained = co_await Server_->Activity()->Drain();
                EXPECT_TRUE(Drained.has_value());
                Result.Drained = Drained.has_value();
            }
            const auto PeerDrained = co_await Peer_->Activity()->Drain();
            EXPECT_TRUE(PeerDrained.has_value());
            Result.Drained = Result.Drained && PeerDrained.has_value();
            Deadline_.cancel();
        }

    private:
        /**
         * @brief 背压写入迟迟未完成时请求关闭并停止事件循环。
         * @param[out] Result 接收看门狗超时状态。
         * @param Error 计时器完成错误；取消等错误使回调直接返回。
         */
        auto OnBackpressureWatchdog(ScenarioResult& Result, const boost::system::error_code& Error)
            -> void
        {
            if (Error)
                return;
            Result.CompletionTimedOut = true;
            (void)ServerSocket_->Cancel();
            (void)ServerSocket_->Close();
            (void)PeerSocket_->Close();
            Context_.stop();
        }

        /**
         * @brief 根据场景建立载体装饰链并执行服务端握手。
         * @return 等待结束表示服务端握手完成；预读、分配或握手失败时抛出异常。
         */
        auto HandshakeServer()
            -> Net::awaitable<void>
        {
            Prism::SharedIoTransport Carrier = ServerSocket_;
            if (Kind_ == ScenarioKind::NestedPrefix || Kind_ == ScenarioKind::DirectNestedPrefix ||
                Kind_ == ScenarioKind::DirectNestedBackpressure)
            {
                std::array<std::byte, ClientHelloPrefixBytes> Prefix{};
                const auto Read = co_await ServerSocket_->ReadExact(Prefix);
                if (Read.Bytes != Prefix.size() || Read.Failure.Failed())
                    throw std::runtime_error("TLS scenario could not pre-read ClientHello");
                const auto Bytes = Prism::Testing::MakeTransportBytes();
                Inner_ = AddPreview(ServerSocket_, {std::span(Prefix).subspan(OuterPrefixBytes), Bytes, {}});
                Outer_ = AddPreview(Inner_, {std::span(Prefix).first(OuterPrefixBytes), Bytes, {}});
                Carrier = Outer_;
            }
            if (Kind_ == ScenarioKind::OpaqueDecorator || Kind_ == ScenarioKind::DirectOpaqueDecorator)
            {
                Observed_ = std::make_shared<TlsProbe>(ServerSocket_);
                Carrier = Observed_;
            }
            Server_ = std::make_shared<Prism::Transport::TlsStream>(
                Prism::Transport::Connector(std::move(Carrier)), ServerContext_);
            co_await Server_->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable);
        }

        /**
         * @brief 从服务端底层套接字读取一条完整 TLS 记录。
         * @return 等待读取完成后交付拥有型密文字节；头或载荷读取失败时抛出异常。
         */
        auto CaptureRecord()
            -> Net::awaitable<std::vector<std::byte>>
        {
            std::array<std::byte, TlsRecordHeaderBytes> Header{};
            const auto HeaderRead = co_await ServerSocket_->ReadExact(Header);
            if (HeaderRead.Bytes != Header.size() || HeaderRead.Failure.Failed())
                throw std::runtime_error("TLS scenario could not read its record header");
            const auto Length =
                (std::to_integer<std::size_t>(Header[3]) << 8U) | std::to_integer<std::size_t>(Header[4]);
            std::vector<std::byte> Ciphertext(Header.size() + Length);
            std::copy(Header.begin(), Header.end(), Ciphertext.begin());
            const auto Payload =
                co_await ServerSocket_->ReadExact(std::span(Ciphertext).subspan(Header.size()));
            if (Payload.Bytes != Length || Payload.Failure.Failed())
                throw std::runtime_error("TLS scenario could not read its complete ciphertext");
            co_return Ciphertext;
        }

        /**
         * @brief 多轮读取并核验对端发来的明文。
         * @param[in,out] Result 接收读取结果，须保持有效直至任务完成。
         * @return 等待结束表示各轮读取和内容检查完成；失败时抛出异常。
         */
        auto ReadDuplex(ScenarioResult& Result)
            -> Net::awaitable<void>
        {
            for (std::size_t Round = 0; Round < DuplexRounds; ++Round)
            {
                co_await ReadPayload(Result);
                if (Result.Error || Result.Data != ExpectedBytes)
                    throw std::runtime_error("TLS scenario changed its inbound plaintext");
            }
        }

        /**
         * @brief 多轮发送服务端明文并检查对端收到的内容。
         * @param[out] Result 接收各轮内容是否匹配，须保持有效直至任务完成。
         * @return 等待结束表示各轮写入和读取完成；异步失败时抛出异常。
         */
        auto WriteDuplex(ScenarioResult& Result)
            -> Net::awaitable<void>
        {
            Result.WrittenBytesMatch = true;
            for (std::size_t Round = 0; Round < DuplexRounds; ++Round)
            {
                const auto Written =
                    co_await Net::async_write(*Server_, Net::buffer(WriteBytes), Net::use_awaitable);
                std::array<std::byte, WriteBytes.size()> Received{};
                co_await Net::async_read(*Peer_, Net::buffer(Received), Net::use_awaitable);
                if (Written != WriteBytes.size() || Received != WriteBytes)
                    Result.WrittenBytesMatch = false;
            }
        }

        /** @brief 借用的场景事件循环。 */
        Net::io_context& Context_;

        /** @brief 当前载体装饰链和测试场景。 */
        ScenarioKind Kind_;

        /** @brief 持有测试证书和私钥的服务端上下文。 */
        Net::ssl::context ServerContext_;

        /** @brief 用测试证书验证服务端的对端上下文。 */
        Net::ssl::context PeerContext_;

        /** @brief 服务端底部的可靠载体。 */
        std::shared_ptr<Prism::Transport::Reliable> ServerSocket_;

        /** @brief 对端底部的可靠载体。 */
        std::shared_ptr<Prism::Transport::Reliable> PeerSocket_;

        /** @brief 可选的内层预读载体。 */
        Prism::SharedIoTransport Inner_;

        /** @brief 可选的外层预读载体。 */
        Prism::SharedIoTransport Outer_;

        /** @brief 可选的不透明调用观察装饰器。 */
        std::shared_ptr<TlsProbe> Observed_;

        /** @brief 场景服务端 TLS 流。 */
        std::shared_ptr<Prism::Transport::TlsStream> Server_;

        /** @brief 场景对端 TLS 流。 */
        std::shared_ptr<Prism::Transport::TlsStream> Peer_;

        /** @brief 限制场景执行时间的计时器。 */
        Net::steady_timer Deadline_;
    };
} // namespace
