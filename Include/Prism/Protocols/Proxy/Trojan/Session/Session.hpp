/**
 * @file Session.hpp
 * @brief Trojan 流连接对象（装饰器模式：内存策略模板化）
 * @details 包装底层载体并保存请求和认证状态。
 * @note 对齐 mihomo transport：TCP 采用纯流传输语义。
 */

#pragma once
#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Account/Auth/Retry.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Memory/Pointer.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Common/ExactIo.hpp>
#include <Prism/Protocols/Proxy/Trojan/Types.hpp>
#include <Prism/Protocols/Proxy/Trojan/Wire/Address.hpp>
#include <Prism/Protocols/Proxy/Trojan/Wire/Credential.hpp>
#include <Prism/Protocols/Proxy/Trojan/Wire/Packet.hpp>
#include <Prism/Protocols/Proxy/Trojan/Wire/Parser.hpp>
#include <Prism/Protocols/Proxy/Trojan/Wire/Request.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Trojan
{

    namespace Net = boost::asio;

    /**
     * @class Conn
     * @brief Trojan 流连接对象（装饰器模式）
     * @tparam Memory 连接内部缓冲使用的会话内存策略。
     * @details 共享持有底层载体并管理预读缓冲。
     * @note 握手协程不接管自身所有权；调用方须保持连接有效至协程完成。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    class Conn : public Prism::IoTransport
    {
    public:
        /**
         * @brief 构造函数（工厂调用）
         * @param Upstream 按值持有的底层载体共享句柄。
         * @param Password 用于派生 SHA-224 十六进制凭据的协议密码。
         * @param AuthOwner 可选的共享认证器；为空时由连接本地校验凭据。
         */
        explicit Conn(SharedIoTransport Upstream, std::string Password,
            Prism::SharedAuthenticator AuthOwner = {})
            : Prism::IoTransport(
                  [&Upstream]() -> Net::any_io_executor
                  {
                      if (Upstream)
                      {
                          return Upstream->Executor();
                      }
                      return {};
                  }()),
              NextLayer_(std::move(Upstream)), AuthOwner_(std::move(AuthOwner))
        {
            if (!Password.empty() && !AuthOwner_)
                Cred_ = Credential(Password);
        }

        /**
         * @brief 获取底层载体的执行器。
         * @return 有底层载体时返回其执行器，否则返回基类执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override;

        /**
         * @brief 优先交付握手预读，再启动底层部分读。
         * @param[out] Buffer 借用的接收缓冲，保持有效至完成回调返回。
         * @param Handler 接收字节数和失败的完成回调；底层超报映射为 BrokenPipe。
         * @details 预读优先；无上游时交付终态或 IoError。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (Used_ > 0 || ReadTerminal_ || !NextLayer_)
            {
                Prism::IoTransport::PostResult(Executor(), std::move(Handler), TakePending(Buffer));
                return;
            }
            const auto Limit = Buffer.size();
            NextLayer_->ReadSome(Buffer,
                [Limit, Handler = std::move(Handler)](Prism::IoResult Result) mutable
                {
                    if (Result.Bytes > Limit)
                    {
                        Result = {0, Prism::Fault::FromNative(Prism::make_error_code(Error::BrokenPipe))};
                    }
                    Handler(std::move(Result));
                });
        }

        /**
         * @brief 向底层载体启动一次部分写入。
         * @param Buffer 借用的发送缓冲，保持有效且不变至完成回调返回。
         * @param Handler 接收字节数和失败的完成回调；底层超报映射为 BrokenPipe。
         * @details 上游缺失时异步交付 IoError。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (!NextLayer_)
            {
                Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                    Prism::IoResult{0, {Prism::Fault::Code::IoError}});
                return;
            }
            const auto Limit = Buffer.size();
            NextLayer_->WriteSome(Buffer,
                [Limit, Handler = std::move(Handler)](Prism::IoResult Result) mutable
                {
                    if (Result.Bytes > Limit)
                    {
                        Result = {0, Prism::Fault::FromNative(Prism::make_error_code(Error::BrokenPipe))};
                    }
                    Handler(std::move(Result));
                });
        }

        /**
         * @brief 将写半关闭请求转交底层载体。
         * @param Handler 接收半关闭结果的完成回调；无上游时收到 IoError。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (!NextLayer_)
            {
                Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                    Prism::IoResult{0, {Prism::Fault::Code::IoError}});
                return;
            }
            NextLayer_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 向底层载体交付关闭请求。
         * @return 底层关闭请求的结果；没有载体时返回成功。
         * @note 请求完成不表示活动已排空。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override;

        /**
         * @brief 请求取消底层 I/O。
         * @return 底层取消请求的结果；没有载体时返回成功。
         * @note 成功不表示连接已关闭。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override;

        /**
         * @brief 获取内层载体。
         * @return 借用指针；没有载体时为空，本对象持有载体期间有效。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport* override;

        /**
         * @brief 获取只读内层载体。
         * @return 借用指针；没有载体时为空，本对象持有载体期间有效。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport* override;

        /**
         * @brief 移交本对象持有的底层载体句柄。
         * @return 共享句柄；没有载体时为空。
         */
        [[nodiscard]] auto Release()
            -> SharedIoTransport override;

        /**
         * @brief 查询连接是否已握手且仍持有底层载体。
         * @return 已握手且底层载体存在时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsValid() const noexcept
            -> bool
        {
            return NextLayer_ != nullptr && Handshaken_;
        }

        /**
         * @brief 获取底层载体的共享句柄。
         * @return 底层载体的共享句柄；没有载体时为空。
         */
        [[nodiscard]] auto Underlying() noexcept
            -> SharedIoTransport
        {
            return NextLayer_;
        }

        /**
         * @brief 获取会话级内存资源。
         * @return 非拥有资源指针，其有效期不超过本对象。
         * @note 使用该资源的对象须在资源失效前销毁。
         */
        [[nodiscard]] auto Arena() noexcept
            -> Prism::Memory::ResourcePointer;

        /**
         * @brief 客户端发送包含凭据、命令和目标的请求头。
         * @param Target 构建请求头时读取的目标地址，保持有效至构建完成。
         * @param Cmd 请求的连接、包或多路复用命令。
         * @return 等待请求头写入结束；成功无值，失败返回协议或传输错误。
         * @note 此操作只写请求头，不读取对端响应；调用方须保持 Conn 有效至协程完成。
         */
        [[nodiscard]] auto WriteHandshake(const Address& Target, Command Cmd = Command::Connect)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            if (Cmd != Command::Connect && Cmd != Command::UdpAssociate && Cmd != Command::Mux)
            {
                co_return std::unexpected(
                    Prism::Protocol::Common::FailureFromProtocolError(Error::BadMessage));
            }
            const auto Wire = BuildRequest(Cred_, Cmd, Target);
            if (Wire.empty())
            {
                co_return std::unexpected(
                    Prism::Protocol::Common::FailureFromProtocolError(Error::BadAddress));
            }
            const auto Written = co_await Prism::Protocol::Common::WriteAllIo(NextLayer_, Wire);
            if (Written.Failure.Failed())
            {
                co_return std::unexpected(Prism::Protocol::Common::FailureFromIo(Written));
            }
            Handshaken_ = true;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 服务端读取并验证请求头。
         * @param EnableTcp 是否允许 CONNECT 命令。
         * @param EnableUdp 是否允许 UDP_ASSOCIATE 命令。
         * @param EnableMux 是否允许多路复用命令。
         * @return 支持的请求通过认证时返回请求；失败返回读取、协议、认证或取消错误。
         * @note 此操作不发送协议响应；调用方须保持 Conn 有效至协程完成。
         */
        [[nodiscard]] auto ReadHandshake(bool EnableTcp = true, bool EnableUdp = false, bool EnableMux = true)
            -> Net::awaitable<std::expected<RequestHeader, Prism::Fault::Failure>>
        {
            Parser RequestParser("");
            RequestParser.SetCredential(Cred_, !AuthOwner_);
            std::error_code ParseError;
            const auto NeedMore = make_error_code(Error::NeedMore);
            if (!NextLayer_)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            }
            if (Used_ > 0)
            {
                ParseError.clear();
                const auto Consumed =
                    RequestParser.Put(Net::const_buffer(Buf_.data(), Used_), ParseError);
                if (ParseError && ParseError != NeedMore)
                {
                    const auto ParserError = static_cast<Error>(ParseError.value());
                    co_return std::unexpected(
                        Prism::Protocol::Common::FailureFromProtocolError(ParserError));
                }
                if (RequestParser.IsDone())
                {
                    const auto Remain = Used_ - Consumed;
                    if (Remain > 0)
                        std::memmove(Buf_.data(), Buf_.data() + Consumed, Remain);
                    else
                        Buf_.clear();
                    Used_ = Remain;
                }
                else
                {
                    Buf_.clear();
                    Used_ = 0;
                }
            }
            std::array<std::uint8_t, 512> Chunk{};
            while (!RequestParser.IsDone())
            {
                if (ReadTerminal_)
                {
                    co_return std::unexpected(*ReadTerminal_);
                }
                const auto Read = co_await NextLayer_->ReadSome(std::as_writable_bytes(std::span(Chunk)));
                if (Read.Bytes > Chunk.size())
                {
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
                }
                if (Read.Bytes == 0)
                {
                    co_return std::unexpected(Prism::Protocol::Common::FailureFromIo(Read));
                }
                ParseError.clear();
                const auto Consumed =
                    RequestParser.Put(Net::const_buffer(Chunk.data(), Read.Bytes), ParseError);
                if (ParseError && ParseError != NeedMore)
                {
                    const auto ParserError = static_cast<Error>(ParseError.value());
                    co_return std::unexpected(
                        Prism::Protocol::Common::FailureFromProtocolError(ParserError));
                }
                if (RequestParser.IsDone())
                {
                    const auto Remain = Read.Bytes - Consumed;
                    if (Remain > 0)
                    {
                        Buf_.resize(Remain);
                        std::memcpy(Buf_.data(), Chunk.data() + Consumed, Remain);
                        Used_ = Remain;
                    }
                    if (Read.Failure.Failed())
                    {
                        ReadTerminal_ = Read.Failure;
                    }
                }
                else if (Read.Failure.Failed())
                {
                    co_return std::unexpected(Prism::Protocol::Common::FailureFromIo(Read));
                }
            }

            auto Parsed = RequestParser.Get();
            const auto Cmd = Parsed.Cmd;
            if (Cmd == Command::Mux && !EnableMux)
            {
                co_return std::unexpected(
                    Prism::Protocol::Common::FailureFromProtocolError(Error::Unsupported));
            }
            if (Cmd == Command::Connect && !EnableTcp)
            {
                co_return std::unexpected(
                    Prism::Protocol::Common::FailureFromProtocolError(Error::Unsupported));
            }
            if (Cmd == Command::UdpAssociate && !EnableUdp)
            {
                co_return std::unexpected(
                    Prism::Protocol::Common::FailureFromProtocolError(Error::Unsupported));
            }

            if (const auto* Authenticator = AuthOwner_.get())
            {
                const auto CredentialValue = RequestParser.CredentialValue();
                auto AuthenticationResult =
                    Authenticator->Authenticate(Prism::AuthenticationRequest{.AccountId = {},
                        .Identity = {},
                        .Credential = Prism::Account::CredentialView::Token(CredentialValue),
                        .Rate = {}});
                if (!AuthenticationResult &&
                    Prism::Account::IsAuthenticationBusy(AuthenticationResult.error()))
                {
                    auto Retry = [Owner = AuthOwner_,
                                     Credential =
                                         std::string(CredentialValue)]() -> Prism::AuthenticationResult
                    {
                        return Owner->Authenticate(Prism::AuthenticationRequest{
                            .Credential = Prism::Account::CredentialView::Token(Credential)});
                    };
                    AuthenticationResult = co_await Prism::Account::RetryAuthentication(std::move(Retry),
                        AuthenticationResult.error());
                }
                if (!AuthenticationResult)
                {
                    if (AuthenticationResult.error().Code == Prism::Fault::Code::Canceled ||
                        Prism::Account::IsAuthenticationBusy(AuthenticationResult.error()))
                        co_return std::unexpected(AuthenticationResult.error());
                    co_return std::unexpected(
                        Prism::Protocol::Common::FailureFromProtocolError(Error::BadAuth));
                }
                AuthLease_ = std::move(*AuthenticationResult);
                AccountId_ = AuthLease_.AccountId();
                Identity_ = std::string(AuthLease_.Identity());
            }

            Request_ = Parsed;
            Handshaken_ = true;
            co_return Parsed;
        }

        /**
         * @brief 获取服务端握手解析的请求。
         * @return 请求头的借用引用；握手前为默认值，下一次成功握手会覆盖，且引用不得越过对象生命期。
         */
        [[nodiscard]] auto Request() const
            -> const RequestHeader&;

        /**
         * @brief 移交协议认证取得的账户租约。
         * @return 尚无账户租约时为空；移交后本对象不再持有该租约。
         */
        [[nodiscard]] auto TakeAuthLease()
            -> Prism::Account::AccountLease
        {
            return std::move(AuthLease_);
        }

        /**
         * @brief 获取认证后的账户标识。
         * @return 当前记录的账户标识，尚未设置时为默认值。
         */
        [[nodiscard]] auto AccountId() const noexcept
            -> Prism::AccountId
        {
            return AccountId_;
        }

        /**
         * @brief 获取认证后的身份文本。
         * @return 尚无身份时为空；视图在身份更新或销毁对象后失效。
         */
        [[nodiscard]] auto Identity() const noexcept
            -> std::string_view
        {
            return Identity_;
        }

    private:
        /**
         * @brief 消费握手期间保存的转发前缀。
         * @param Buffer 仅在调用期间借用的目标缓冲。
         * @return 复制的字节数；缓冲或前缀为空时返回零。
         */
        [[nodiscard]] auto ReadForwardingPrefix(std::span<std::byte> Buffer) noexcept
            -> std::size_t override
        {
            if (Buffer.empty())
            {
                return 0;
            }
            if (Used_ == 0)
            {
                return 0;
            }
            return TakePending(Buffer).Bytes;
        }

        /**
         * @brief 为已握手的 CONNECT 请求获取下层转发载体。
         * @return 握手未完成、命令非 CONNECT 或底层已移交时为空，否则返回底层句柄。
         */
        [[nodiscard]] auto AcquireTransferNext() noexcept
            -> SharedIoTransport override
        {
            if (!Handshaken_ || Request_.Cmd != Command::Connect)
                return {};
            return NextLayer_;
        }

        /**
         * @brief 在原域借用本层完整读取状态。
         * @return 始终包含预读前缀和终态，并随末批前缀交付终态；前缀视图仅在本次同步检查或复制期间有效。
         */
        [[nodiscard]] auto SnapshotTransferRead() const noexcept
            -> std::optional<TransferReadState> override
        {
            return TransferReadState{std::as_bytes(std::span(Buf_.data(), Used_)),
                ReadTerminal_.value_or(Prism::Fault::Failure{}), TransferTerminalDelivery::WithLastPrefix};
        }

        /** @brief 确认转发移交后清除已移交的预读和终态。 */
        auto CommitTransferRead() noexcept
            -> void override
        {
            Buf_.clear();
            Used_ = 0;
            ReadTerminal_.reset();
        }

        /**
         * @brief 读取一段数据，优先消费握手期间的预读。
         * @param[out] Buffer 借用的接收缓冲，保持有效至协程完成。
         * @return 返回读取字节数和终态；无上游且无预读终态时返回 IoError。
         * @note 调用方须保持 Conn 有效至协程完成。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            if (Used_ > 0 || ReadTerminal_)
            {
                co_return TakePending(Buffer);
            }
            if (!NextLayer_)
            {
                co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
            }
            co_return co_await NextLayer_->ReadSome(Buffer);
        }

        /**
         * @brief 向底层载体写入一段数据。
         * @param Buffer 借用且保持不变至协程完成的发送缓冲。
         * @return 返回底层交付的字节数和失败；无上游时返回 IoError。
         * @note 调用方须保持 Conn 有效至协程完成。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            if (!NextLayer_)
            {
                co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
            }
            co_return co_await NextLayer_->WriteSome(Buffer);
        }

        /**
         * @brief 消费握手期间缓存的预读字节。
         * @param[out] Buffer 借用的目标缓冲；为空时不消费数据。
         * @return 有预读字节时返回复制数且暂不交付终态；无字节时返回缓存终态或 IoError。
         */
        [[nodiscard]] auto TakePending(std::span<std::byte> Buffer)
            -> Prism::IoResult
        {
            if (Used_ == 0)
            {
                if (ReadTerminal_)
                {
                    return {0, *ReadTerminal_};
                }
                return {0, {Prism::Fault::Code::IoError}};
            }
            const auto N = std::min(Buffer.size(), Used_);
            std::memcpy(Buffer.data(), Buf_.data(), N);
            if (N < Used_)
            {
                std::memmove(Buf_.data(), Buf_.data() + N, Used_ - N);
            }
            else
            {
                Buf_.clear();
            }
            Used_ -= N;
            return {N, {}};
        }

        /** @brief 共享持有的底层传输。 */
        SharedIoTransport NextLayer_;
        /** @brief 预计算的 SHA224 十六进制凭据。 */
        std::string Cred_;
        /** @brief 共享持有的认证器。 */
        Prism::SharedAuthenticator AuthOwner_{};
        /** @brief 协议认证取得的账户租约。 */
        Prism::Account::AccountLease AuthLease_{};
        /** @brief 认证后的账户标识。 */
        Prism::AccountId AccountId_{};
        /** @brief 认证后保存的身份文本。 */
        std::string Identity_{};
        /** @brief 服务端握手解析出的请求。 */
        RequestHeader Request_;
        /** @brief 会话使用的内存策略。 */
        Memory Mem_;
        /** @brief 暂存握手期间预读字节的缓冲。 */
        typename Memory::template Buffer<std::uint8_t> Buf_{Mem_.Arena()};
        /** @brief 预读缓冲中的有效字节数。 */
        std::size_t Used_{0};
        /** @brief 缓存字节排空后交付的读取终态。 */
        std::optional<Prism::Fault::Failure> ReadTerminal_{};
        /** @brief 是否已经完成协议握手。 */
        bool Handshaken_{false};
    };

    /** @brief 使用默认内存策略的 Trojan 连接共享句柄。 */
    using SharedConn = std::shared_ptr<Conn<>>;

    // 编译期验证：Conn 满足传输接口概念（可被其他协议工厂接收）
    static_assert(Prism::IoTransportLike<Conn<>>);

} // namespace Prism::Trojan

#include <Prism/Protocols/Proxy/Trojan/Session/Methods.hpp>
