/** @file BatchCtx.hpp @brief TLS 写入批次测试使用的会话与计数夹具。 */
#pragma once

#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/ByteStream.hpp>
#include <Prism/Transport/Io/IoCallback.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TlsStream.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/ssl/context.hpp>
#include <gtest/gtest.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <functional>
#include <iostream>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <TestSupport/Fixtures/Transport.hpp>

namespace
{
    namespace Net = boost::asio;
    using Net::experimental::awaitable_operators::operator&&;

    /** @brief 测试载荷大小，单位为字节。 */
    constexpr std::size_t PayloadBytes = 64U * 1024U;
    /** @brief TLS 记录头大小，单位为字节。 */
    constexpr std::size_t TlsRecordHeaderBytes = 5;
    /** @brief 本测试 TLS 1.3 AES-GCM 记录内容的最大字节数。 */
    constexpr std::size_t Tls13AesGcmRecordLength = 16U * 1024U + 1U + 16U;
    /** @brief TLS 1.3 AES-GCM 内部类型和认证标签的总字节数。 */
    constexpr std::size_t Tls13AesGcmRecordContentOverhead = 17;
    /** @brief TLS 记录头、内部类型和认证标签的总字节数。 */
    constexpr std::size_t Tls13AesGcmRecordOverhead = 22;
    /** @brief 本测试是否允许空应用数据记录。 */
    constexpr bool AllowEmptyApplicationRecords = false;
    /** @brief 注入部分写入时单次转发的最大字节数。 */
    constexpr std::size_t PartialWriteLimit = 4096;
    /** @brief TLS 应用数据记录类型值。 */
    constexpr std::uint8_t ApplicationDataRecord = 0x17;
    /** @brief 单次场景的超时时间。 */
    constexpr auto ScenarioDeadline = std::chrono::seconds(10);

    /** @brief 持有服务端和对端测试 socket。 */
    struct SocketPair final
    {
        /** @brief 已接收连接的服务端 socket。 */
        Net::ip::tcp::socket Server;
        /** @brief 主动连接的对端 socket。 */
        Net::ip::tcp::socket Peer;
    };

    /** @brief 保存解析出的 TLS 记录类型和长度。 */
    struct ParsedRecord final
    {
        /** @brief TLS 记录头中的类型。 */
        std::uint8_t Type{0};
        /** @brief TLS 记录内容的字节数，不含记录头。 */
        std::uint16_t Length{0};
    };

    /** @brief 保存解析出的 TLS 记录及未解析尾部长度。 */
    struct ParsedRecords final
    {
        /** @brief 按出现顺序解析出的完整记录。 */
        std::vector<ParsedRecord> Records;
        /** @brief 无法解析为完整记录的末尾字节数。 */
        std::size_t UnparsedTail{0};
    };

    /** @brief 汇总 TLS 写入、分段及记录观察值。 */
    struct WriteMetrics final
    {
        /** @brief 上层写入成功取得有效进度的次数。 */
        std::size_t UpperCalls{0};
        /** @brief 上层写入报告的明文字节数。 */
        std::size_t UpperBytes{0};
        /** @brief 捕获期间下层写入启动次数。 */
        std::size_t LowerStartWrites{0};
        /** @brief 记录装饰器收到的写入请求总字节数。 */
        std::size_t LowerRequestBytes{0};
        /** @brief 装饰器收到的外层写入请求总字节数。 */
        std::size_t OuterRequestBytes{0};
        /** @brief 装饰器转交内层的写入请求总字节数。 */
        std::size_t InnerRequestBytes{0};
        /** @brief 下层回执中计入捕获内容的完成字节数。 */
        std::size_t LowerCompletedBytes{0};
        /** @brief 下层回执小于原始请求的次数。 */
        std::size_t LowerPartials{0};
        /** @brief 下层失败或回执超出原始请求的计数。 */
        std::size_t LowerFailures{0};
        /** @brief 已捕获的下层密文字节数。 */
        std::size_t LowerCiphertextBytes{0};
        /** @brief 完整解析出的 TLS 记录数。 */
        std::size_t RecordCount{0};
        /** @brief 长度等于 AES-GCM 内容开销的记录数。 */
        std::size_t EmptyRecordCount{0};
        /** @brief 按顺序保存的 TLS 记录内容长度。 */
        std::vector<std::uint16_t> RecordLengths;
        /** @brief 按顺序保存的 TLS 记录类型。 */
        std::vector<std::uint8_t> RecordTypes;
        /** @brief 未解析为完整 TLS 记录的末尾字节数。 */
        std::size_t UnparsedTail{0};
        /** @brief 对端读到的明文是否与期望前缀一致。 */
        bool PeerPlaintextOk{false};
        /** @brief 场景期限是否到达。 */
        bool TimedOut{false};
        /** @brief 场景执行、收尾或期限是否失败。 */
        bool ScenarioFailed{false};
        /** @brief 场景完成回调是否已执行。 */
        bool Completed{false};
        /** @brief 场景是否启用了部分写入注入。 */
        bool PartialInjected{false};
    };

    /**
     * @brief 在回环地址建立一对已连接 socket。
     * @param Executor 两端 socket 使用的执行器。
     * @return 服务端和主动连接端的 socket；系统调用失败时抛出异常。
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
     * @brief 在 server Reliable 外包一层不透明载体，强制 TlsInput 走 fallback。
     */
    class RecordingTransmission final : public Prism::IoCarrier
    {
    public:
        /** @brief 载体读写和半关闭的完成回调类型。 */
        using Completion = Prism::IoCarrier::Completion;

        /** @brief 保存测试载体的 I/O 计数和密文快照。 */
        struct SnapshotData final
        {
            /** @brief 捕获期间启动的写入次数。 */
            std::size_t StartWrites{0};
            /** @brief 外层写入请求总字节数。 */
            std::size_t OuterRequestBytes{0};
            /** @brief 转交内层的写入请求总字节数。 */
            std::size_t InnerRequestBytes{0};
            /** @brief 写回执计入捕获内容的完成字节数。 */
            std::size_t CompletedBytes{0};
            /** @brief 写回执小于原始请求的次数。 */
            std::size_t Partials{0};
            /** @brief 写入失败及回执超出原始请求的计数。 */
            std::size_t Failures{0};
            /** @brief 读取启动次数。 */
            std::size_t Reads{0};
            /** @brief 写半关闭启动次数。 */
            std::size_t Shutdowns{0};
            /** @brief 按完成进度捕获的密文字节。 */
            std::vector<std::byte> Ciphertext;
        };

        /**
         * @brief 创建不暴露中继直通流的记录装饰器。
         * @param Inner 持有并转交操作的非空下层载体。
         */
        explicit RecordingTransmission(Prism::SharedIoCarrier Inner)
            : Prism::IoCarrier(Inner->Executor()), Inner_(std::move(Inner))
        {
        }

        /**
         * @brief 借用下层载体。
         * @return 装饰器持有的下层指针；使用期间须保持装饰器存活。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier* override
        {
            return Inner_.get();
        }

        /**
         * @brief 以只读方式借用下层载体。
         * @return 装饰器持有的下层指针；使用期间须保持装饰器存活。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier* override
        {
            return Inner_.get();
        }

        /**
         * @brief 阻止测试场景借用中继直通流。
         * @return 始终返回空指针。
         */
        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<Prism::Transport::ByteStream> override
        {
            return {};
        }

        /**
         * @brief 清空统计并启用写入捕获。
         * @param PartialLimit 单次向下层转发的字节上限；零表示不限制。
         */
        auto BeginCapture(const std::size_t PartialLimit = 0) noexcept
            -> void
        {
            Capturing_ = true;
            PartialLimit_ = PartialLimit;
            StartWrites_ = 0;
            OuterRequestBytes_ = 0;
            InnerRequestBytes_ = 0;
            CompletedBytes_ = 0;
            Partials_ = 0;
            Failures_ = 0;
            Reads_ = 0;
            Shutdowns_ = 0;
            Ciphertext_.clear();
        }

        /**
         * @brief 设置后续捕获写入的转发上限。
         * @param Value 单次转发的字节上限；零表示不限制。
         */
        auto SetPartialLimit(const std::size_t Value) noexcept
            -> void
        {
            PartialLimit_ = Value;
        }

        /**
         * @brief 复制当前计数和密文。
         * @return 当前观察值的独立快照。
         */
        [[nodiscard]] auto Snapshot() const
            -> SnapshotData
        {
            return SnapshotData{StartWrites_,    OuterRequestBytes_, InnerRequestBytes_,
                                CompletedBytes_, Partials_,          Failures_,
                                Reads_,          Shutdowns_,         Ciphertext_};
        }

    protected:
        /**
         * @brief 记录读取启动并向下层转交。
         * @param Buffer 借用的接收缓冲，须保持有效至 Handler 返回。
         * @param Handler 接收下层读取结果的回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++Reads_;
            Inner_->ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 向下层转交写入，并在捕获期记录请求和回执。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至 Handler 返回。
         * @param Handler 接收下层写入结果的回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (!Capturing_)
            {
                Inner_->WriteSome(Buffer, std::move(Handler));
                return;
            }
            ++StartWrites_;
            OuterRequestBytes_ += Buffer.size();
            auto Requested = std::vector<std::byte>(Buffer.begin(), Buffer.end());
            auto Forward = Buffer;
            if (PartialLimit_ != 0)
            {
                Forward = Buffer.first((std::min)(PartialLimit_, Buffer.size()));
            }
            InnerRequestBytes_ += Forward.size();
            Inner_->WriteSome(Forward, WriteCompletion(*this, std::move(Requested), std::move(Handler)));
        }

        /**
         * @brief 记录半关闭启动并向下层转交。
         * @param Handler 接收下层半关闭结果的回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            ++Shutdowns_;
            Inner_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 向下层转交关闭请求。
         * @return 返回下层关闭请求的受理结果或失败原因。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return Inner_->Close();
        }

        /**
         * @brief 向下层转交取消请求。
         * @return 返回下层取消请求的受理结果或失败原因。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Inner_->Cancel();
        }

    private:
        /** @brief 记录测试载体的写入完成结果。 */
        class WriteCompletion final : public Prism::Transport::Detail::AssociatedCompletion<Completion>
        {
        public:
            /**
             * @brief 保存请求副本并接管原完成回调。
             * @param Owner 借用的记录装饰器，须在回调返回前保持有效。
             * @param Requested 写入请求的独立字节副本。
             * @param Handler 接收原始写入结果的回调。
             */
            WriteCompletion(RecordingTransmission& Owner, std::vector<std::byte> Requested,
                            Completion Handler)
                : AssociatedCompletion(std::move(Handler)), Owner_(&Owner), Requested_(std::move(Requested))
            {
            }

            /**
             * @brief 更新捕获统计并交付原始写入结果。
             * @param Result 下层回执的字节数和失败原因。
             */
            auto operator()(Prism::IoResult Result)
                -> void
            {
                Owner_->CompleteWrite(Requested_, Result);
                std::move(this->Handler_)(std::move(Result));
            }

        private:
            /** @brief 回调期间借用的记录装饰器。 */
            RecordingTransmission* Owner_;
            /** @brief 原写入请求的字节副本。 */
            std::vector<std::byte> Requested_;
        };

        /**
         * @brief 根据下层回执更新密文、部分写入及失败统计。
         * @param Requested 原写入请求的字节副本。
         * @param Result 下层回执的字节数和失败原因。
         */
        auto CompleteWrite(const std::vector<std::byte>& Requested, const Prism::IoResult& Result)
            -> void
        {
            const auto Count = (std::min)(Result.Bytes, Requested.size());
            if (Result.Bytes > Requested.size())
                ++Failures_;
            Ciphertext_.insert(Ciphertext_.end(), Requested.begin(), Requested.begin() + Count);
            CompletedBytes_ += Count;
            if (Result.Bytes < Requested.size())
                ++Partials_;
            if (Result.Failure.Failed())
                ++Failures_;
        }

        /** @brief 持有并执行操作的下层载体。 */
        Prism::SharedIoCarrier Inner_;
        /** @brief 是否启用写入捕获。 */
        bool Capturing_{false};
        /** @brief 单次向下层转发的字节上限；零表示不限制。 */
        std::size_t PartialLimit_{0};
        /** @brief 捕获期间启动的写入次数。 */
        std::size_t StartWrites_{0};
        /** @brief 捕获期间收到的外层写入请求总字节数。 */
        std::size_t OuterRequestBytes_{0};
        /** @brief 捕获期间转交下层的写入请求总字节数。 */
        std::size_t InnerRequestBytes_{0};
        /** @brief 写回执计入捕获内容的完成字节数。 */
        std::size_t CompletedBytes_{0};
        /** @brief 写回执小于原始请求的次数。 */
        std::size_t Partials_{0};
        /** @brief 写入失败及回执超出原始请求的计数。 */
        std::size_t Failures_{0};
        /** @brief 读取启动次数。 */
        std::size_t Reads_{0};
        /** @brief 写半关闭启动次数。 */
        std::size_t Shutdowns_{0};
        /** @brief 按完成进度捕获的密文字节。 */
        std::vector<std::byte> Ciphertext_;
    };

    /** @brief 保存 TLS 测试期限及端点观察状态。 */
    struct TlsDeadlineState final
    {
        /** @brief 期限到达时标记超时的场景指标。 */
        std::shared_ptr<WriteMetrics> Metrics;
        /** @brief 期限到达时尝试取消的服务端载体。 */
        std::weak_ptr<Prism::Transport::Reliable> ServerReliable;
        /** @brief 期限到达时尝试取消的对端载体。 */
        std::weak_ptr<Prism::Transport::Reliable> PeerReliable;
        /** @brief 期限回调是否仍有权处理本次超时。 */
        std::atomic<bool> Armed{false};
    };

    /**
     * @brief 获取协商密码套件的名称。
     * @param Cipher 待查询的密码套件，可为空。
     * @return 非空时返回套件名称；为空时返回占位文本。
     */
    [[nodiscard]] auto CipherName(const SSL_CIPHER* Cipher)
        -> std::string
    {
        if (Cipher)
        {
            return std::string(SSL_CIPHER_get_name(Cipher));
        }
        return "<none>";
    }

    /** @brief 持有 TLS 测试端点并协调握手、期限和关闭。 */
    class TlsSession final
    {
    public:
        /**
         * @brief 构造本地 TLS 测试端点和记录载体。
         * @param Executor 两端载体及期限计时器使用的执行器。
         */
        explicit TlsSession(Net::any_io_executor Executor)
            : Executor_(std::move(Executor)), ServerContext_(Net::ssl::context::tls_server),
              PeerContext_(Net::ssl::context::tls_client), Deadline_(Executor_)
        {
            ConfigureContexts();
            auto Pair = ConnectLoopback(Executor_);
            ServerReliable_ = std::make_shared<Prism::Transport::Reliable>(std::move(Pair.Server));
            PeerReliable_ = std::make_shared<Prism::Transport::Reliable>(std::move(Pair.Peer));
            Recording_ = std::make_shared<RecordingTransmission>(ServerReliable_);
            Peer_ = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(PeerReliable_),
                                                                  PeerContext_);
            if (SSL_set1_host(Peer_->native_handle(), "localhost") != 1)
                throw std::runtime_error("could not configure TLS peer hostname");
            Server_ = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(Recording_),
                                                                    ServerContext_);
        }

        /** @brief 撤销期限并尝试取消计时器。 */
        ~TlsSession()
        {
            try
            {
                DisarmDeadline();
            }
            catch (...)
            {
            }
        }

        /**
         * @brief 借用服务端 TLS 流。
         * @return 会话持有的服务端引用；使用时须保持会话存活。
         */
        [[nodiscard]] auto Server() noexcept
            -> Prism::Transport::TlsStream&
        {
            return *Server_;
        }

        /**
         * @brief 借用对端 TLS 流。
         * @return 会话持有的对端引用；使用时须保持会话存活。
         */
        [[nodiscard]] auto Peer() noexcept
            -> Prism::Transport::TlsStream&
        {
            return *Peer_;
        }

        /**
         * @brief 借用服务端的记录装饰器。
         * @return 会话持有的装饰器引用；使用时须保持会话存活。
         */
        [[nodiscard]] auto Recording() noexcept
            -> RecordingTransmission&
        {
            return *Recording_;
        }

        /**
         * @brief 启动场景超时计时器。
         * @param Metrics 期限到达时记录超时的共享指标。
         */
        auto ArmDeadline(std::shared_ptr<WriteMetrics> Metrics)
            -> void
        {
            DeadlineState_ = std::make_shared<TlsDeadlineState>();
            DeadlineState_->Metrics = std::move(Metrics);
            DeadlineState_->ServerReliable = ServerReliable_;
            DeadlineState_->PeerReliable = PeerReliable_;
            DeadlineState_->Armed.store(true);
            Deadline_.expires_after(ScenarioDeadline);
            Deadline_.async_wait([State = DeadlineState_](const boost::system::error_code Error)
                                 { OnDeadline(State, Error); });
        }

        /**
         * @brief 完成两端握手并验证 TLS 版本和密码套件。
         * @return 等待握手和校验结束；失败通过协程抛出异常。
         */
        [[nodiscard]] auto Handshake()
            -> Net::awaitable<void>
        {
            co_await (Peer_->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable) &&
                      Server_->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable));
            if (SSL_version(Server_->native_handle()) != TLS1_3_VERSION ||
                SSL_version(Peer_->native_handle()) != TLS1_3_VERSION)
                throw std::runtime_error("TLS scenario did not negotiate TLS 1.3");
            const auto* ServerCipher = SSL_get_current_cipher(Server_->native_handle());
            const auto* PeerCipher = SSL_get_current_cipher(Peer_->native_handle());
            const auto ServerCipherName = CipherName(ServerCipher);
            const auto PeerCipherName = CipherName(PeerCipher);
            std::cout << "[TlsWriteBatchingTest] negotiated cipher server=" << ServerCipherName
                      << " peer=" << PeerCipherName << '\n';
            if (ServerCipherName != "TLS_AES_128_GCM_SHA256" || PeerCipherName != "TLS_AES_128_GCM_SHA256")
                throw std::runtime_error("TLS scenario did not negotiate AES-128-GCM");
            Recording_->BeginCapture();
        }

        /**
         * @brief 撤销期限，关闭夹具载体并等待 TLS 活动排空。
         * @return 等待关闭回执和活动排空检查结束。
         */
        [[nodiscard]] auto Close()
            -> Net::awaitable<void>
        {
            DisarmDeadline();
            Prism::SharedIoCarrier Carriers[] = {Recording_, ServerReliable_, PeerReliable_};
            for (auto& Carrier : Carriers)
            {
                if (!Carrier)
                    continue;
                const auto Receipt = co_await Prism::Testing::CloseFixture(Carrier);
                Prism::Testing::ExpectFixtureCloseReceipt(Receipt);
            }
            if (Server_)
            {
                const auto Drained = co_await Server_->Activity()->Drain();
                EXPECT_TRUE(Drained.has_value());
            }
            if (Peer_)
            {
                const auto Drained = co_await Peer_->Activity()->Drain();
                EXPECT_TRUE(Drained.has_value());
            }
        }

    private:
        /**
         * @brief 有效期限到达时标记超时并请求取消两端载体。
         * @param State 计时器回调持有的期限状态，可为空。
         * @param Error 计时器结果；有错误时不处理。
         */
        static auto OnDeadline(const std::shared_ptr<TlsDeadlineState>& State,
                               const boost::system::error_code Error)
            -> void
        {
            if (Error || !State)
                return;
            // 同一 strand 仍显式消费 Armed，延迟取消 handler 不会重复访问 Metrics。
            if (!State->Armed.exchange(false))
                return;
            if (!State->Metrics)
                return;
            State->Metrics->TimedOut = true;
            const auto Server = State->ServerReliable.lock();
            const auto Peer = State->PeerReliable.lock();
            if (Server)
                (void)Server->Cancel();
            if (Peer)
                (void)Peer->Cancel();
        }

        /** @brief 撤销期限状态并取消计时器。 */
        auto DisarmDeadline()
            -> void
        {
            if (DeadlineState_)
            {
                DeadlineState_->Armed.store(false);
                DeadlineState_->Metrics.reset();
            }
            (void)Deadline_.cancel();
        }

        /** @brief 为两端配置测试证书、TLS 版本和服务端会话策略。 */
        auto ConfigureContexts()
            -> void
        {
            const auto Repository = std::filesystem::path{PRISM_TEST_REPO_ROOT};
            const auto Certificate = (Repository / "cert.pem").generic_string();
            const auto Key = (Repository / "key.pem").generic_string();
            ServerContext_.use_certificate_chain_file(Certificate);
            ServerContext_.use_private_key_file(Key, Net::ssl::context::pem);
            PeerContext_.load_verify_file(Certificate);
            PeerContext_.set_verify_mode(Net::ssl::verify_peer);
            for (auto* Context : {&ServerContext_, &PeerContext_})
            {
                if (SSL_CTX_set_min_proto_version(Context->native_handle(), TLS1_3_VERSION) != 1)
                    throw std::runtime_error("could not set TLS 1.3 minimum version");
                if (SSL_CTX_set_max_proto_version(Context->native_handle(), TLS1_3_VERSION) != 1)
                    throw std::runtime_error("could not set TLS 1.3 maximum version");
            }
            if (SSL_CTX_set_num_tickets(ServerContext_.native_handle(), 0) != 1)
                throw std::runtime_error("could not disable TLS session tickets");
            (void)SSL_CTX_set_session_cache_mode(ServerContext_.native_handle(), SSL_SESS_CACHE_OFF);
        }

        /** @brief 两端载体和计时器使用的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 服务端证书和 TLS 配置。 */
        Net::ssl::context ServerContext_;
        /** @brief 对端证书校验和 TLS 配置。 */
        Net::ssl::context PeerContext_;
        /** @brief 控制场景超时的计时器。 */
        Net::steady_timer Deadline_;
        /** @brief 服务端底层 TCP 载体。 */
        std::shared_ptr<Prism::Transport::Reliable> ServerReliable_;
        /** @brief 对端底层 TCP 载体。 */
        std::shared_ptr<Prism::Transport::Reliable> PeerReliable_;
        /** @brief 包装服务端载体并捕获写入的装饰器。 */
        std::shared_ptr<RecordingTransmission> Recording_;
        /** @brief 服务端 TLS 流。 */
        std::shared_ptr<Prism::Transport::TlsStream> Server_;
        /** @brief 对端 TLS 流。 */
        std::shared_ptr<Prism::Transport::TlsStream> Peer_;
        /** @brief 期限回调共享的状态。 */
        std::shared_ptr<TlsDeadlineState> DeadlineState_;
    };

} // namespace
