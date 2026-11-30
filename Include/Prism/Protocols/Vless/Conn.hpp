/**
 * @file Conn.hpp
 * @brief VLESS 流连接对象（TCP，实现 Transmission）
 * @details 单条 VLESS 连接的完整协议状态：
 * - 客户端握手：WriteHandshake(Target, Cmd)（发送请求头 →
 *   读取 2 字节响应校验 Version 回显）
 * - 服务端握手：ReadHandshake() 增量解析请求，校验 version/uuid/cmd/atyp，发送 2 字节响应。
 * 握手后为纯字节流透传（预读缓冲优先）。UDP 数据面由 Dgram.hpp
 * 提供（独立包连接类型，嵌入本连接）。
 */

#pragma once
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <vector>
#include <string_view>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Account/Authenticator.hpp>
#include <Prism/Account/AuthenticationRetry.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Common/ExactIo.hpp>
#include <Prism/Transport/Transmission.hpp>
#include <Prism/Protocols/Vless/AddressCodec.hpp>
#include <Prism/Protocols/Vless/BeastCodec.hpp>
#include <Prism/Protocols/Vless/RequestCodec.hpp>
#include <Prism/Protocols/Vless/UdpCodec.hpp>
#include <Prism/Protocols/Vless/Types.hpp>
#include <Prism/Transport/IByteStream.hpp>

namespace Prism::Vless
{

    namespace Net = boost::asio;

    /**
     * @class Conn
     * @brief VLESS 流连接对象
     * @details 单条连接的协议状态：双端握手、数据透传、预读缓冲。
     * 实现 Transmission 接口可挂载装饰器链。由工厂创建，
     * 调用方以 shared_ptr 持有。
     */
    // 握手最多暂存一个 1 KiB 读取块；更大的调用方分配仍由 arena 上游承接。
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<1024>>
    class Conn : public Prism::Transmission
    {
    public:
        /**
         * @brief 构造函数（工厂调用）
         * @param Upstream 上游传输（所有权移交）
         * @param Uuid 协议 UUID（16 字节，凭据/校验用）
         * @param AuthOwner 认证器共享所有权
         */
        explicit Conn(
            SharedTransmission Upstream,
            std::array<std::uint8_t, UuidLen> Uuid,
            Prism::SharedAuthenticator AuthOwner = {})
            : Prism::Transmission(Upstream ? Upstream->Executor() : Net::any_io_executor{}),
              NextLayer_(std::move(Upstream)), Uuid_(Uuid), AuthOwner_(std::move(AuthOwner))
        {
        }

        /**
         * @brief 获取执行器
         */
        [[nodiscard]] auto Executor() const -> Net::any_io_executor override
        {
            if (!NextLayer_)
            {
                return Prism::Transmission::Executor();
            }
            return NextLayer_->Executor();
        }

        /**
         * @brief 预读缓冲优先的部分读；结果与借用沿正式前门交付一次
         * @param Buffer 接收缓冲区（借用到 completion 返回）
         * @param Handler 正式完成；命中预读缓冲或上游已释放时异步交付
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler) -> void override
        {
            if (Used_ > 0 || ReadTerminal_ || !NextLayer_)
            {
                Prism::Transmission::PostResult(Executor(), std::move(Handler), TakePending(Buffer));
                return;
            }
            auto Self = std::static_pointer_cast<Conn>(Transmission::shared_from_this());
            NextLayer_->ReadSome(Buffer,
                [Self, Handler = std::move(Handler)](Prism::IoResult Result) mutable
                {
                    if (Result.Failure.Failed() && !Self->ReadTerminal_)
                    {
                        Self->ReadTerminal_ = Result.Failure;
                    }
                    Prism::Transmission::PostResult(
                        Self->Executor(), std::move(Handler), std::move(Result));
                });
        }

        /**
         * @brief 底层透传写入，保持短写语义
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void override
        {
            if (!NextLayer_)
            {
                Prism::Transmission::PostResult(Executor(), std::move(Handler), Prism::IoResult{0, {Prism::Fault::Code::IoError}});
                return;
            }
            NextLayer_->WriteSome(Buffer, std::move(Handler));
        }

        /** @brief 真实写半关闭转交底层载体；读取方向保持可用。 */
        auto StartWriteShutdown(Completion Handler) -> void override
        {
            if (!NextLayer_)
            {
                Prism::Transmission::PostResult(Executor(), std::move(Handler), Prism::IoResult{0, {Prism::Fault::Code::IoError}});
                return;
            }
            NextLayer_->WriteShutdown(std::move(Handler));
        }

        /** @brief 封止并交付底层关闭；实际退出由 Activity()->Drain() 另行等待。 */
        [[nodiscard]] auto OnClose() -> ControlResult override
        {
            if (NextLayer_)
            {
                return NextLayer_->Close();
            }
            return {};
        }

        /** @brief 可重复取消底层 I/O；成功不表示连接已关闭。 */
        [[nodiscard]] auto OnCancel() -> ControlResult override
        {
            if (NextLayer_)
            {
                return NextLayer_->Cancel();
            }
            return {};
        }

        /**
         * @brief 获取内层传输（装饰器链导航）
         */
        [[nodiscard]] auto NextLayer() noexcept -> Prism::Transmission * override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 获取内层传输（const 版本）
         */
        [[nodiscard]] auto NextLayer() const noexcept -> const Prism::Transmission * override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 释放底层传输所有权
         */
        [[nodiscard]] auto Release() -> SharedTransmission override
        {
            return std::move(NextLayer_);
        }
        /**
         * @brief 会话是否有效（已握手且底层存在）
         * @return 有效返回 true
         */
        [[nodiscard]] auto IsValid() const noexcept -> bool
        {
            return NextLayer_ != nullptr && Handshaken_;
        }

        /**
         * @brief 获取底层传输引用（非拥有）
         * @return 底层传输
         */
        [[nodiscard]] auto Underlying() noexcept -> SharedTransmission
        {
            return NextLayer_;
        }

        /**
         * @brief 获取会话级内存竞技场
         * @return 非拥有资源指针（供握手/解析的临时分配）
         * @note 分配的对象随 Conn 存活，Conn 析构时一次性回收
         */
        [[nodiscard]] auto Arena() noexcept -> Prism::Memory::ResourcePointer
        {
            return Mem_.Arena();
        }

        /**
         * @brief 客户端握手：发送请求头 + 读取 2 字节响应
         * @param Target 目标地址
         * @param Cmd 命令（默认 Tcp；UDP 场景传 Udp）
         * @return 错误码
         * @details 构造请求头（version/uuid/cmd/Target）发送，
         * 读取 2 字节响应校验 Version 回显（对齐 Xray）。
         */
        [[nodiscard]] auto WriteHandshake(
            const Address &Target,
            Command Cmd = Command::Tcp) -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            if (Cmd != Command::Tcp && Cmd != Command::Udp && Cmd != Command::Mux)
            {
                co_return std::unexpected(Prism::Protocol::Common::FailureFromProtocolError(Error::BadMessage));
            }
            RequestHeader RequestValue;
            RequestValue.Version = ProtocolVersion;
            RequestValue.Uuid = Uuid_;
            RequestValue.Cmd = Cmd;
            RequestValue.Target = Target;
            const auto Wire = BuildRequest(RequestValue);
            if (Wire.empty())
            {
                co_return std::unexpected(Prism::Protocol::Common::FailureFromProtocolError(Error::BadAddress));
            }
            const auto Written = co_await Prism::Protocol::Common::WriteAllIo(NextLayer_, Wire);
            if (Written.Failure.Failed())
            {
                co_return std::unexpected(Prism::Protocol::Common::FailureFromIo(Written));
            }

            std::array<std::uint8_t, 2> Response{};
            const auto Read = co_await ReadExactIo(Response);
            if (Read.Failure.Failed())
            {
                co_return std::unexpected(Prism::Protocol::Common::FailureFromIo(Read));
            }
            if (Response[0] != ProtocolVersion)
            {
                co_return std::unexpected(Prism::Protocol::Common::FailureFromProtocolError(Error::BadMagic));
            }
            if (Response[1] != 0x00)
            {
                co_return std::unexpected(Prism::Protocol::Common::FailureFromProtocolError(Error::BadMessage));
            }
            Handshaken_ = true;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 服务端握手：增量解析请求头、校验并发送响应。
         * @param EnableTcp 是否允许 TCP 命令
         * @param EnableUdp 是否允许 UDP 命令
         * @param EnableMux 保留兼容参数；TCP handler 不暴露 MUX 数据面
         * @return 错误码与解析的请求
         * @details 保留同次读取中的后续载荷与终态；认证失败时不发送响应。
         */
        [[nodiscard]] auto ReadHandshake(bool EnableTcp = true, bool EnableUdp = true,
                                          bool EnableMux = true)
            -> Net::awaitable<std::expected<RequestHeader, Prism::Fault::Failure>>;

    private:
        [[nodiscard]] auto ReadHandshakeOnExecutor(bool EnableTcp, bool EnableUdp, bool EnableMux)
            -> Net::awaitable<std::expected<RequestHeader, Prism::Fault::Failure>>;

    public:

        /**
         * @brief 获取服务端握手解析的请求
         * @return 请求（ReadHandshake 成功后有效）
         */
        [[nodiscard]] auto Parsed() const -> const RequestHeader &
        {
            return Parsed_;
        }

        /**
         * @brief 转移协议认证产生的账户租约
         * @return 已认证账户租约；无目录认证时为空
         */
        [[nodiscard]] auto TakeAuthLease() -> Prism::Account::AccountLease
        {
            return std::move(AuthLease_);
        }

        /** @brief 获取认证后的 typed 账户身份。 */
        [[nodiscard]] auto AccountId() const noexcept -> Prism::AccountId
        {
            return AccountId_;
        }

        /** @brief 获取认证后的非敏感身份文本。 */
        [[nodiscard]] auto Identity() const noexcept -> std::string_view
        {
            return Identity_;
        }

        /**
         * @brief 精确分段读取（供包连接复用预读缓冲）
         * @param Buffer 目标缓冲区
         * @return true = 失败（EOF / 底层错误）
         */
        [[nodiscard]] auto ReadExact(std::span<std::uint8_t> Buffer)
            -> Net::awaitable<bool>
        {
            const auto Result = co_await ReadExactIo(Buffer);
            co_return Result.Failure.Failed() || Result.Bytes != Buffer.size();
        }

    private:
        [[nodiscard]] auto ReadForwardingPrefix(std::span<std::byte> Buffer) noexcept -> std::size_t override
        {
            return Buffer.empty() || Used_ == 0 ? 0 : TakePending(Buffer).Bytes;
        }

        [[nodiscard]] auto AcquireTransferNext() noexcept -> SharedTransmission override
        {
            if (!Handshaken_ || (Parsed_.Cmd != Command::Tcp && Parsed_.Cmd != Command::Mux)) return {};
            return NextLayer_;
        }

        /**
         * @brief 稳态 relay 借用：握手完成后逐层下传；预读残留由组合流先行交付，不拒绝接管。
         * @details 所有权：返回流以 shared_ptr 保活本连接，借用期不超过 relay owner 生存期；
         *          预读字节（mihomo 常把首字节载荷与请求头打进同一 TLS record）按序先于底层流交付，
         *          预读附带的读终态在缓冲排空后交付，与 Transmission 前门语义一致。
         */
        [[nodiscard]] auto AcquireRelayStream() -> std::unique_ptr<Prism::Transport::IByteStream> override
        {
            if (!Handshaken_ || Parsed_.Cmd != Command::Tcp || !NextLayer_)
            {
                return {};
            }
            auto Inner = NextLayer_->AcquireRelayStream();
            if (!Inner)
            {
                return {};
            }
            try
            {
                auto Owner = std::static_pointer_cast<Conn>(Transmission::shared_from_this());
                return std::make_unique<PendingRelayStream>(std::move(Owner), std::move(Inner));
            }
            catch (...)
            {
                return {};
            }
        }

        [[nodiscard]] auto SnapshotTransferRead() const noexcept -> std::optional<TransferReadState> override
        {
            return TransferReadState{std::as_bytes(std::span(Buf_.data(), Used_)),
                ReadTerminal_.value_or(Prism::Fault::Failure{}), TransferTerminalDelivery::WithLastPrefix};
        }

        auto CommitTransferRead() noexcept -> void override
        {
            Buf_.clear();
            Used_ = 0;
            ReadTerminal_.reset();
        }

        /**
         * @brief VLESS 稳态 relay 流：先交付预读缓冲，排空后直通内层借用流。
         * @details 每个方向至多一项 I/O 由 relay 泵保证；半关闭只转发给内层，预读不影响写向。
         */
        class PendingRelayStream final : public Prism::Transport::IByteStream
        {
        public:
            PendingRelayStream(std::shared_ptr<Conn> Owner,
                std::unique_ptr<Prism::Transport::IByteStream> Inner) noexcept
                : Owner_(std::move(Owner)), Inner_(std::move(Inner))
            {
            }

            [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
                -> Net::awaitable<Prism::IoResult> override
            {
                if (Buffer.empty())
                {
                    co_return Prism::IoResult{};
                }
                if (Owner_->Used_ != 0 || Owner_->ReadTerminal_)
                {
                    const auto Pending = Owner_->TakePending(Buffer);
                    if (Pending.Bytes != 0 || Pending.Failure.Failed() || Owner_->Used_ != 0)
                    {
                        co_return Pending;
                    }
                }
                co_return co_await Inner_->ReadSome(Buffer);
            }

            [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
                -> Net::awaitable<Prism::IoResult> override
            {
                co_return co_await Inner_->WriteSome(Buffer);
            }

            [[nodiscard]] auto ShutdownWrite() -> Net::awaitable<ControlResult> override
            {
                co_return co_await Inner_->ShutdownWrite();
            }

            [[nodiscard]] auto Executor() const -> Net::any_io_executor override
            {
                return Inner_->Executor();
            }

        private:
            std::shared_ptr<Conn> Owner_;
            std::unique_ptr<Prism::Transport::IByteStream> Inner_;
        };

        /** @brief 消费预读缓冲；无缓冲或上游已释放时返回 0 字节与确定的领域失败码。 */
        [[nodiscard]] auto TakePending(std::span<std::byte> Buffer) -> Prism::IoResult
        {
            if (Used_ == 0)
            {
                if (ReadTerminal_)
                {
                    return {0, *ReadTerminal_};
                }
                return {0, {Prism::Fault::Code::InvalidArgument}};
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
            if (Used_ == 0U && ReadTerminal_)
            {
                return {N, *ReadTerminal_};
            }
            return {N, {}};
        }

        /**
         * @brief 读取地址体（ATYP 已从尾部解析）
         * @param Output 输出地址
         * @return 错误码
         * @note 转发层：统一实现见 Protocol/common::ReadAddressBody
         */
        [[nodiscard]] auto ReadAddressBody(Address &Output) -> Net::awaitable<Error>
        {
            return Prism::Protocol::Common::ReadAddressBody(
                Output,
                [this](std::span<std::uint8_t> Buffer) -> Net::awaitable<bool>
                {
                    return ReadExactImpl(Buffer);
                });
        }

        /**
         * @brief 精确读取指定字节数（内部缓冲优先 + 底层补充）
         * @param Buffer 目标缓冲区
         * @return true = 失败（EOF / 底层错误）
         */
        [[nodiscard]] auto ReadExactImpl(std::span<std::uint8_t> Buffer)
            -> Net::awaitable<bool>
        {
            if (Buffer.empty())
            {
                co_return false;
            }
            const auto Result = co_await ReadExactIo(Buffer);
            co_return Result.Failure.Failed() || Result.Bytes != Buffer.size();
        }

        /** @brief 读取协议字段；公开 ReadExact 保留回放层和同读终态。 */
        [[nodiscard]] auto ReadExactIo(std::span<std::uint8_t> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            if (Buffer.empty())
            {
                co_return Prism::IoResult{};
            }
            auto Result = co_await Prism::Transmission::ReadExact(
                std::span<std::byte>(
                    reinterpret_cast<std::byte *>(Buffer.data()),
                    Buffer.size()));
            if (Result.Failure.Code == Prism::Fault::Code::InvalidArgument)
            {
                Result.Failure.Code = Prism::Fault::Code::IoError;
            }
            if (Result.Failure.Failed())
            {
                ReadTerminal_ = Result.Failure;
                if (Result.Bytes == Buffer.size())
                {
                    Result.Failure = {};
                }
            }
            co_return Result;
        }

        /**
         * @brief 发送全部字节
         * @param Data 数据
         * @return true = 失败
         */
        [[nodiscard]] auto SendBytes(std::span<const std::uint8_t> Data) const
            -> Net::awaitable<bool>
        {
            std::size_t Done = 0;
            while (Done < Data.size())
            {
                if (!NextLayer_)
                {
                    co_return true;
                }
                const auto Part = co_await NextLayer_->WriteSome(
                    std::span<const std::byte>(reinterpret_cast<const std::byte *>(Data.data() + Done),
                                               Data.size() - Done));
                if (Part.Failure.Failed())
                {
                    co_return true;
                }
                if (Part.Bytes == 0 || Part.Bytes > Data.size() - Done)
                {
                    co_return true; // 底层零字节写入，防死循环
                }
                Done += Part.Bytes;
            }
            co_return false;
        }

        SharedTransmission NextLayer_;          ///< 上游传输（独占所有权）
        std::array<std::uint8_t, UuidLen> Uuid_; ///< 协议 UUID（凭据/校验）
        Prism::SharedAuthenticator AuthOwner_{}; ///< 认证器共享所有权
        Prism::Account::AccountLease AuthLease_{}; ///< 协议认证租约
        Prism::AccountId AccountId_{};              ///< typed 账户身份
        std::string Identity_{};                      ///< 非敏感身份文本
        RequestHeader Parsed_;                   ///< 服务端握手解析结果
        Memory Mem_;                     ///< 会话内存策略（Arena，热路径零释放分配）
        typename Memory::template Buffer<std::uint8_t> Buf_{Mem_.Arena()}; ///< 预读缓冲（隧道数据暂存）
        std::size_t Used_{0};                     ///< 缓冲中有效字节数
        std::optional<Prism::Fault::Failure> ReadTerminal_{}; ///< 缓存字节排空后的终态
        bool Handshaken_{false};         ///< 握手完成标志
    };


    /// 流连接共享指针
    using SharedConn = std::shared_ptr<Conn<>>;

    static_assert(Prism::TransmissionLike<Conn<>>);

} // namespace Prism::Vless

#include <Prism/Protocols/Vless/ServerHandshake.hpp>
