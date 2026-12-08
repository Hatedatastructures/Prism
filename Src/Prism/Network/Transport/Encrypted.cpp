/** @file Encrypted.cpp @brief TLS stream 装饰层、writer driver 与握手实现。 */
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Network/Transport/Activity/Owner.hpp>
#include <Prism/Network/Transport/Activity/WritePort.hpp>
#include <Prism/Network/Transport/Encrypted.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Network/Transport/TlsStream.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/parallel_group.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl/error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <openssl/ssl.h>

#include <chrono>
#include <memory>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Transport::Detail
{
    /** @brief 将加密载体的 TLS 中继操作提供为借用字节流。
     * @note 调用方须保活载体，直到借用流和在途操作退出。 */
    class EncryptedRelayStream final : public ByteStream
    {
    public:
        /**
         * @brief 借用加密载体以执行中继操作。
         * @param Owner 非空载体，须活到借用流及在途操作退出。
         */
        explicit EncryptedRelayStream(Encrypted* Owner) noexcept : Owner_(Owner)
        {
        }

        /**
         * @brief 在中继独占期读取 TLS 明文。
         * @param[out] Buffer 接收缓冲，须保持有效至操作完成。
         * @return 等待读取结束，交付字节数和失败原因。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            co_return co_await Owner_->Stream().ReadRelay(Buffer);
        }

        /**
         * @brief 在中继独占期写入 TLS 明文。
         * @param Buffer 输入缓冲，须保持有效且不变至操作完成。
         * @return 等待写入结束，交付字节数和失败原因。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            co_return co_await Owner_->Stream().WriteRelay(Buffer);
        }

        /**
         * @brief 在中继独占期发送本端 TLS 关闭通知。
         * @return 等待写半关闭结束；成功无值，失败时返回原因。
         * @note 成功后读取方向仍可用。
         */
        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<ByteStream::ControlResult> override
        {
            co_return co_await Owner_->Stream().WriteShutdownRelay();
        }

        /**
         * @brief 获取载体的执行器。
         * @return 借用载体所使用的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Owner_->Executor();
        }

    private:
        /** @brief 由调用方保活的加密载体。 */
        Encrypted* Owner_;
    };

    /** @brief 将 TLS 流适配为写入器的底层写入能力。 */
    class TlsWriteDriver final : public WritePort
    {
    public:
        /**
         * @brief 持有 TLS 流并组合其活动状态。
         * @param Stream 非空 TLS 流，其下层载体须存在。
         */
        explicit TlsWriteDriver(std::shared_ptr<TlsStream> Stream)
            : Stream_(std::move(Stream)), Activity_(MakeActivityGroup(Stream_->Activity(),
                                              std::vector<std::shared_ptr<Contract::TransportAction>>{
                                                  Stream_->next_layer().NextLayer()->Activity()}))
        {
        }

        /**
         * @brief 获取 TLS 流的执行器。
         * @return TLS 流使用的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Stream_->get_executor();
        }

        /**
         * @brief 获取 TLS 流及其下层的组合活动状态。
         * @return 共享持有的活动状态。
         */
        [[nodiscard]] auto Activity() const
            -> std::shared_ptr<Contract::TransportAction> override
        {
            return Activity_;
        }

        /**
         * @brief 提交一次 TLS 明文的部分写入。
         * @param Buffer 输入缓冲，须保持有效且不变至 Handler 返回。
         * @param Handler 接收实际写入字节数和失败原因。
         */
        auto WritePartial(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Stream_->WriteSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 提交本端 TLS 写半关闭。
         * @param Handler 接收关闭通知的发送结果。
         * @note 成功后读取方向仍可用。
         */
        auto WriteShutdown(Completion Handler)
            -> void override
        {
            Stream_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 向下层载体提交取消请求。
         * @return 返回下层请求结果；下层不存在时返回成功。
         */
        [[nodiscard]] auto Cancel()
            -> ControlResult override
        {
            if (auto* Inner = Stream_->next_layer().NextLayer())
                return Inner->Cancel();
            return {};
        }

        /**
         * @brief 向下层载体提交关闭请求。
         * @return 返回下层请求结果；下层不存在时返回成功。
         */
        [[nodiscard]] auto Close()
            -> ControlResult override
        {
            if (auto* Inner = Stream_->next_layer().NextLayer())
                return Inner->Close();
            return {};
        }

    private:
        /** @brief 写入器使用并持有的 TLS 流。 */
        std::shared_ptr<TlsStream> Stream_;
        /** @brief TLS 流及下层载体的组合活动状态。 */
        std::shared_ptr<Contract::TransportAction> Activity_;
    };
} // namespace Prism::Transport::Detail

namespace Prism::Transport
{
    Encrypted::Encrypted(SharedStream Stream)
        : IoTransport(Stream->get_executor()), Stream_(std::move(Stream)),
          Writer_(std::make_shared<Writer>(std::make_shared<Detail::TlsWriteDriver>(Stream_))),
          Activity_(MakeActivityGroup(IoTransport::Activity(),
              std::vector<std::shared_ptr<Contract::TransportAction>>{Writer_->Activity(),
                  Stream_->Activity(), Stream_->RelayActivity(), Stream_->DataPlaneActivity()}))
    {
    }

    Encrypted::~Encrypted() = default;

    auto Encrypted::Activity() const noexcept
        -> std::shared_ptr<Contract::TransportAction>
    {
        if (Activity_)
            return Activity_;
        return IoTransport::Activity();
    }

    auto Encrypted::NextLayer() noexcept
        -> IoTransport*
    {
        if (!Stream_)
            return nullptr;
        return Stream_->next_layer().NextLayer();
    }

    auto Encrypted::NextLayer() const noexcept
        -> const IoTransport*
    {
        if (!Stream_)
            return nullptr;
        return Stream_->next_layer().NextLayer();
    }

    auto Encrypted::Stream() noexcept
        -> StreamType&
    {
        return *Stream_;
    }

    auto Encrypted::Stream() const noexcept
        -> const StreamType&
    {
        return *Stream_;
    }

    auto Encrypted::StreamOwner() const noexcept
        -> SharedStream
    {
        return Stream_;
    }

    auto Encrypted::ReleaseStream()
        -> std::expected<SharedStream, Fault::Failure>
    {
        if (IsIoTransferSealed())
            return std::unexpected(Fault::Failure{Fault::Code::Canceled});
        if (!Stream_)
        {
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        }
        if (!IoIdle() || !Writer_->IsIdle() || !Stream_->IsIdle())
        {
            return std::unexpected(Fault::Failure{Fault::Code::WouldBlock});
        }
        auto Result = std::move(Stream_);
        Writer_.reset();
        Activity_.reset();
        return Result;
    }

    auto Encrypted::NativeDataPlaneLeaf() noexcept
        -> std::shared_ptr<Reliable>
    {
        auto* Root = NextLayer();
        if (Root)
        {
            return Root->DataPlaneLeaf();
        }
        return std::shared_ptr<Reliable>{};
    }

    auto Encrypted::HasNativeDataPlane() noexcept
        -> bool
    {
        return static_cast<bool>(NativeDataPlaneLeaf());
    }

    auto Encrypted::ActivateOnExecutor(std::shared_ptr<Encrypted> Owner)
        -> Net::awaitable<std::expected<std::shared_ptr<ByteStream>, Fault::Failure>>
    {
        auto Leaf = Owner->NativeDataPlaneLeaf();
        if (!Leaf)
            co_return std::unexpected(Fault::Failure{Fault::Code::NotSupported});
        auto Stream = Owner->Stream_;
        if (!Stream->ClaimHandshake())
            co_return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        if (!Owner->SealIoForTransfer())
            co_return std::unexpected(Fault::Failure{Fault::Code::Canceled});
        auto Result = co_await Owner->DrainIoForTransfer();
        if (Result)
            Result = co_await Owner->Writer_->DrainForTransfer();
        if (!Result)
            co_return std::unexpected(Result.error());
        if (!Owner->CommitIoTransfer())
            co_return std::unexpected(Fault::Failure{Fault::Code::Canceled});
        auto Plane = co_await Stream->ActivateSealedDataPlane(std::move(Leaf));
        if (!Plane)
            co_return std::unexpected(Plane.error());
        co_return std::shared_ptr<ByteStream>(std::move(*Plane));
    }

    auto Encrypted::Activate(std::shared_ptr<Encrypted> Owner)
        -> Net::awaitable<std::expected<std::shared_ptr<ByteStream>, Fault::Failure>>
    {
        if (!Owner)
            co_return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        std::expected<std::shared_ptr<ByteStream>, Fault::Failure> Result;
        try
        {
            if (Prism::Executor::RunningInThisThread(Owner->Executor()))
                Result = co_await ActivateOnExecutor(Owner);
            else
                Result =
                    co_await Net::co_spawn(Owner->Executor(), ActivateOnExecutor(Owner), Net::use_awaitable);
        }
        catch (const boost::system::system_error& Error)
        {
            Result = std::unexpected(Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
        catch (const std::bad_alloc&)
        {
            Result = std::unexpected(Fault::Failure{Fault::Code::ResourceUnavailable});
        }
        catch (...)
        {
            Result = std::unexpected(Fault::Failure{Fault::Code::IoError});
        }
        if (!Result || !*Result)
        {
            Fault::Failure Failure{Fault::Code::Blocked};
            if (!Result)
            {
                Failure = Result.error();
            }
            (void)Owner->Close();
            (void)co_await Owner->Activity()->Drain();
            co_return std::unexpected(Failure);
        }
        co_return Result;
    }

    auto Encrypted::AcquireRelayStream()
        -> std::unique_ptr<ByteStream>
    {
        if (!Stream_)
            return {};
        return std::make_unique<Detail::EncryptedRelayStream>(this);
    }

    auto Encrypted::StartRead(std::span<std::byte> Buffer, Completion Handler)
        -> void
    {
        if (!Stream_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0, {Fault::Code::InvalidArgument}});
            return;
        }
        Stream_->ReadSome(Buffer, std::move(Handler));
    }

    auto Encrypted::StartWrite(std::span<const std::byte> Buffer, Completion Handler)
        -> void
    {
        if (!Stream_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0, {Fault::Code::InvalidArgument}});
            return;
        }
        Writer_->WriteBorrowed(Buffer, std::move(Handler));
    }

    auto Encrypted::StartWriteShutdown(Completion Handler)
        -> void
    {
        if (!Stream_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0, {Fault::Code::InvalidArgument}});
            return;
        }
        Writer_->WriteShutdown(std::move(Handler));
    }

    auto Encrypted::OnClose()
        -> ControlResult
    {
        if (!Stream_)
            return {};
        return Writer_->Close();
    }

    auto Encrypted::OnCancel()
        -> ControlResult
    {
        if (!Stream_)
            return {};
        return Writer_->Cancel();
    }

    auto Encrypted::HandshakeFailure(const SharedStream& Stream, boost::system::error_code Error)
        -> Fault::Failure
    {
        auto Failure = Fault::FromNative(static_cast<std::error_code>(Error));
        if (Error.category() == Net::error::get_ssl_category() ||
            Error.category() == Net::ssl::error::get_stream_category())
        {
            Failure.Code = Fault::Code::TlsHsfail;
            auto* PeerCertificate = SSL_get_peer_certificate(Stream->native_handle());
            const bool HasPeerCertificate = PeerCertificate != nullptr;
            if (PeerCertificate)
            {
                X509_free(PeerCertificate);
            }
            // 没有对端证书时不使用 verify_result 覆盖真实的协议/密码套件告警。
            if (HasPeerCertificate && SSL_get_verify_result(Stream->native_handle()) != X509_V_OK)
            {
                Failure.Code = Fault::Code::Verifyfail;
            }
        }
        return Failure;
    }

    auto Encrypted::ReadNegotiatedTlsInfo(const SharedStream& Stream)
        -> NegotiatedTlsInfo
    {
        NegotiatedTlsInfo Result;
        const auto* Tls = Stream->native_handle();
        if (const auto* ServerName = SSL_get_servername(Tls, TLSEXT_NAMETYPE_host_name))
        {
            Result.ServerName = ServerName;
        }
        const std::uint8_t* Alpn = nullptr;
        unsigned AlpnLength = 0;
        SSL_get0_alpn_selected(Tls, &Alpn, &AlpnLength);
        if (Alpn && AlpnLength != 0)
        {
            Result.Alpn.assign(reinterpret_cast<const char*>(Alpn), AlpnLength);
        }
        if (const auto* Version = SSL_get_version(Tls))
        {
            Result.Version = Version;
        }
        Result.EchAccepted = SSL_ech_accepted(Tls) == 1;
        return Result;
    }

    auto Encrypted::SslHandshake(HandshakeRequest Request)
        -> Net::awaitable<HandshakeResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        HandshakeResult Result;
        if (!Request.Inbound)
        {
            Result.Failure = {Fault::Code::InvalidArgument};
            Result.Recovered = std::move(Request.Inbound);
            co_return Result;
        }
        const auto Now = std::chrono::steady_clock::now();
        if (Request.Deadline <= Now)
        {
            Result.Failure = {Fault::Code::Timeout};
            Result.Recovered = std::move(Request.Inbound);
            co_return Result;
        }
        auto Stream =
            std::make_shared<StreamType>(Connector(std::move(Request.Inbound)), Request.Context.get());
        if (Request.Role == HandshakeRole::Client && !Request.ServerName.empty() &&
            SSL_set_tlsext_host_name(Stream->native_handle(), Request.ServerName.c_str()) != 1)
        {
            Result.Failure = {Fault::Code::InvalidArgument};
            Result.Recovered = Stream->next_layer().Release();
            co_return Result;
        }
        if (Request.Role == HandshakeRole::Server && !Request.ServerName.empty())
        {
            Result.Failure = {Fault::Code::InvalidArgument};
            Result.Recovered = Stream->next_layer().Release();
            co_return Result;
        }
        auto HandshakeType = Net::ssl::stream_base::client;
        if (Request.Role == HandshakeRole::Server)
        {
            HandshakeType = Net::ssl::stream_base::server;
        }
        const auto Executor = Stream->get_executor();
        const auto Remaining = Request.Deadline - Now;
        boost::system::error_code Error;
        bool TimedOut = false;
        if (Remaining >= std::chrono::milliseconds(500) && Prism::Executor::IsStrand(Executor))
        {
            struct HandshakeWatch final
            {
                std::weak_ptr<StreamType> Stream;
                bool Finished{false};
                bool TimedOut{false};
            };

            struct CoarseHandshakeWheel final
            {
                struct Entry final
                {
                    std::chrono::steady_clock::time_point Deadline;
                    std::weak_ptr<HandshakeWatch> Target;
                };

                std::uintptr_t ContextTag{0U};
                std::optional<Net::steady_timer> Timer;
                std::vector<Entry> Entries;
                std::size_t ActiveCount{0U};
                bool Armed{false};

                auto ScheduleTick() -> void
                {
                    if (!Timer || !Armed)
                        return;
                    Timer->expires_after(std::chrono::milliseconds(250));
                    Timer->async_wait(
                        [this](const boost::system::error_code TimerErr) noexcept
                        {
                            if (TimerErr || !Armed)
                                return;
                            const auto TickNow = std::chrono::steady_clock::now();
                            std::size_t WriteIdx = 0U;
                            for (std::size_t ReadIdx = 0U; ReadIdx < Entries.size(); ++ReadIdx)
                            {
                                auto Target = Entries[ReadIdx].Target.lock();
                                if (!Target || Target->Finished)
                                    continue;
                                if (TickNow >= Entries[ReadIdx].Deadline)
                                {
                                    Target->TimedOut = true;
                                    if (auto Locked = Target->Stream.lock())
                                    {
                                        if (auto* Inner = Locked->next_layer().NextLayer())
                                            (void)Inner->Cancel();
                                    }
                                    continue;
                                }
                                if (WriteIdx != ReadIdx)
                                    Entries[WriteIdx] = std::move(Entries[ReadIdx]);
                                ++WriteIdx;
                            }
                            Entries.resize(WriteIdx);
                            if (ActiveCount == 0U && Entries.empty())
                            {
                                Armed = false;
                                Timer.reset();
                                return;
                            }
                            ScheduleTick();
                        });
                }

                [[nodiscard]] auto Register(const Net::any_io_executor& Exec,
                    const std::chrono::steady_clock::time_point DeadlineValue,
                    const std::shared_ptr<HandshakeWatch>& Target) -> bool
                {
                    const auto Tag = reinterpret_cast<std::uintptr_t>(&Exec.context());
                    if (ContextTag != Tag)
                    {
                        if (ActiveCount != 0U)
                            return false;
                        Armed = false;
                        Timer.reset();
                        Entries.clear();
                        ContextTag = Tag;
                    }
                    Entries.push_back(Entry{DeadlineValue, Target});
                    ++ActiveCount;
                    if (!Armed)
                    {
                        Timer.emplace(Exec);
                        Armed = true;
                        ScheduleTick();
                    }
                    return true;
                }

                auto Unregister() noexcept -> void
                {
                    if (ActiveCount == 0U)
                        return;
                    --ActiveCount;
                    if (ActiveCount == 0U)
                    {
                        Armed = false;
                        Entries.clear();
                        Timer.reset();
                    }
                }
            };

            static thread_local CoarseHandshakeWheel ThreadHandshakeWheel{};

            struct WatchGuard final
            {
                std::shared_ptr<HandshakeWatch> Watch;
                bool Registered{false};

                ~WatchGuard() noexcept
                {
                    if (Watch)
                        Watch->Finished = true;
                    if (Registered)
                        ThreadHandshakeWheel.Unregister();
                }
            };

            auto Watch = std::make_shared<HandshakeWatch>(HandshakeWatch{Stream, false, false});
            WatchGuard Guard{Watch, false};
            if (ThreadHandshakeWheel.Register(Executor, Request.Deadline, Watch))
            {
                Guard.Registered = true;
                co_await Stream->async_handshake(HandshakeType, Net::redirect_error(Net::use_awaitable, Error));
                TimedOut = Watch->TimedOut;
            }
            else
            {
                Net::steady_timer Deadline(Executor);
                Deadline.expires_at(Request.Deadline);
                auto [Order, HsError, TimerError] =
                    co_await Net::experimental::make_parallel_group(
                        Stream->async_handshake(HandshakeType, Net::deferred), Deadline.async_wait(Net::deferred))
                        .async_wait(Net::experimental::wait_for_one(), Net::use_awaitable);
                Error = HsError;
                TimedOut = (Order[0] == 1 && !TimerError);
            }
        }
        else
        {
            Net::steady_timer Deadline(Executor);
            Deadline.expires_at(Request.Deadline);
            auto [Order, HsError, TimerError] =
                co_await Net::experimental::make_parallel_group(
                    Stream->async_handshake(HandshakeType, Net::deferred), Deadline.async_wait(Net::deferred))
                    .async_wait(Net::experimental::wait_for_one(), Net::use_awaitable);
            Error = HsError;
            TimedOut = (Order[0] == 1 && !TimerError);
        }
        if (Error)
            Result.Failure = HandshakeFailure(Stream, Error);
        if (TimedOut)
            Result.Failure.Code = Fault::Code::Timeout;
        if (Result.Failure.Succeeded())
        {
            Result.Negotiated = ReadNegotiatedTlsInfo(Stream);
            Result.Stream = std::move(Stream);
            co_return Result;
        }
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        const auto Drained = co_await Stream->Activity()->Drain();
        if (!Drained)
        {
            Result.Failure = Drained.error();
            Result.Stream = std::move(Stream);
            co_return Result;
        }
        Result.Recovered = Stream->next_layer().Release();
        co_return Result;
    }

    auto MakeEncrypted(Encrypted::SharedStream Stream)
        -> SharedIoTransport
    {
        return std::make_shared<Encrypted>(std::move(Stream));
    }
} // namespace Prism::Transport
