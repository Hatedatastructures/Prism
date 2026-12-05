/**
 * @file Conn.hpp
 * @brief VLESS 流连接对象（TCP，实现 IoCarrier）
 * @details 管理握手、预读缓冲和流传输。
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
#include <Prism/Account/AuthPort.hpp>
#include <Prism/Account/AuthRetry.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Common/ExactIo.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Protocols/Vless/AddrCodec.hpp>
#include <Prism/Protocols/Vless/Parser.hpp>
#include <Prism/Protocols/Vless/ReqCodec.hpp>
#include <Prism/Protocols/Vless/UdpCodec.hpp>
#include <Prism/Protocols/Vless/Types.hpp>
#include <Prism/Transport/ByteStream.hpp>

namespace Prism::Vless
{

    namespace Net = boost::asio;

    /**
     * @class Conn
     * @brief VLESS 流连接对象
     * @tparam Memory 连接使用的会话内存策略。
     * @details 实现握手、预读和流透传。
     * @note 调用方须以 shared_ptr 持有连接。
     * @note 握手最多暂存一个 1 KiB 读取块；更大的调用方分配仍由 arena 上游承接。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<1024>>
    class Conn : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 构造函数（工厂调用）
         * @param Upstream 共享持有的上游传输。
         * @param Uuid 协议 UUID（16 字节，凭据/校验用）
         * @param AuthOwner 认证器共享所有权
         */
        explicit Conn(
            SharedIoCarrier Upstream,
            std::array<std::uint8_t, UuidLen> Uuid,
            Prism::SharedAuthenticator AuthOwner = {})
            : Prism::IoCarrier([&]() -> Net::any_io_executor
              {
                  if (Upstream)
                  {
                      return Upstream->Executor();
                  }
                  return {};
              }()),
              NextLayer_(std::move(Upstream)), Uuid_(Uuid), AuthOwner_(std::move(AuthOwner))
        {
        }

        /**
         * @brief 获取执行器。
         * @return 上游执行器；没有上游时返回基类执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            if (!NextLayer_)
            {
                return Prism::IoCarrier::Executor();
            }
            return NextLayer_->Executor();
        }

        /**
         * @brief 预读缓冲优先的部分读；结果与借用沿正式前门交付一次
         * @param Buffer 接收缓冲区（借用到 completion 返回）
         * @param Handler 正式完成；命中预读缓冲或上游已释放时异步交付
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (Used_ > 0 || ReadTerminal_ || !NextLayer_)
            {
                Prism::IoCarrier::PostResult(Executor(), std::move(Handler), TakePending(Buffer));
                return;
            }
            auto Self = std::static_pointer_cast<Conn>(IoCarrier::shared_from_this());
            NextLayer_->ReadSome(Buffer,
                [Self, Handler = std::move(Handler)](Prism::IoResult Result) mutable
                {
                    if (Result.Failure.Failed() && !Self->ReadTerminal_)
                    {
                        Self->ReadTerminal_ = Result.Failure;
                    }
                    Prism::IoCarrier::PostResult(
                        Self->Executor(), std::move(Handler), std::move(Result));
                });
        }

        /**
         * @brief 向底层传输转交部分写入。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至 Handler 开始执行。
         * @param Handler 接收写入进度和结果。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (!NextLayer_)
            {
                Prism::IoCarrier::PostResult(Executor(), std::move(Handler),
                    Prism::IoResult{0, {Prism::Fault::Code::IoError}});
                return;
            }
            NextLayer_->WriteSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 向底层载体转交写半关闭。
         * @param Handler 接收半关闭结果。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (!NextLayer_)
            {
                Prism::IoCarrier::PostResult(Executor(), std::move(Handler),
                    Prism::IoResult{0, {Prism::Fault::Code::IoError}});
                return;
            }
            NextLayer_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 请求关闭底层载体。
         * @return 底层关闭结果；没有底层载体时返回成功。
         * @note 活动退出须另行排空。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            if (NextLayer_)
            {
                return NextLayer_->Close();
            }
            return {};
        }

        /**
         * @brief 请求取消底层 I/O。
         * @return 底层取消结果；没有底层载体时返回成功。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            if (NextLayer_)
            {
                return NextLayer_->Cancel();
            }
            return {};
        }

        /**
         * @brief 借用内层传输。
         * @return 内层指针；没有传输时为空，移出传输或销毁连接后不得继续借用。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier * override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 借用只读内层传输。
         * @return 内层指针；没有传输时为空，移出传输或销毁连接后不得继续借用。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier * override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 移出本连接持有的底层传输句柄。
         * @return 原共享句柄；没有传输时为空。
         */
        [[nodiscard]] auto Release()
            -> SharedIoCarrier override
        {
            return std::move(NextLayer_);
        }

        /**
         * @brief 查询握手标志和底层传输。
         * @return 已握手且持有底层传输时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsValid() const noexcept
            -> bool
        {
            return NextLayer_ != nullptr && Handshaken_;
        }

        /**
         * @brief 获取底层传输。
         * @return 共享句柄；没有上游时为空。
         */
        [[nodiscard]] auto Underlying() noexcept
            -> SharedIoCarrier
        {
            return NextLayer_;
        }

        /**
         * @brief 获取连接内存策略的资源指针。
         * @return 内存策略提供的资源指针。
         */
        [[nodiscard]] auto Arena() noexcept
            -> Prism::Memory::ResourcePointer
        {
            return Mem_.Arena();
        }

        /**
         * @brief 客户端握手：发送请求头 + 读取 2 字节响应
         * @param Target 借用的目标地址，须保持有效至协程结束。
         * @param Cmd 请求命令。
         * @return 等待握手结束；成功无值，失败返回协议或 I/O 错误。
         */
        [[nodiscard]] auto WriteHandshake(
            const Address &Target,
            Command Cmd = Command::Tcp)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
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
         * @param EnableMux 是否允许 MUX 命令。
         * @return 等待握手结束；成功返回请求，失败返回协议、认证或 I/O 错误。
         * @note 保留同次读取中的后续载荷与终态；认证失败时不发送响应。
         */
        [[nodiscard]] auto ReadHandshake(bool EnableTcp = true, bool EnableUdp = true,
                                          bool EnableMux = true)
            -> Net::awaitable<std::expected<RequestHeader, Prism::Fault::Failure>>;

    private:
        /**
         * @brief 在连接执行器上读取、认证请求并发送响应。
         * @param EnableTcp 是否允许 TCP 命令。
         * @param EnableUdp 是否允许 UDP 命令。
         * @param EnableMux 是否允许 MUX 命令。
         * @return 等待握手结束；成功返回请求，失败返回相应错误。
         */
        [[nodiscard]] auto ReadHandshakeOnExecutor(bool EnableTcp, bool EnableUdp, bool EnableMux)
            -> Net::awaitable<std::expected<RequestHeader, Prism::Fault::Failure>>;

    public:

        /**
         * @brief 获取服务端握手解析的请求
         * @return 连接内请求引用；连接存活期间有效，后续握手可更新内容。
         */
        [[nodiscard]] auto Parsed() const
            -> const RequestHeader &
        {
            return Parsed_;
        }

        /**
         * @brief 转移协议认证产生的账户租约
         * @return 已认证账户租约；无目录认证时为空
         */
        [[nodiscard]] auto TakeAuthLease()
            -> Prism::Account::AccountLease
        {
            return std::move(AuthLease_);
        }

        /**
         * @brief 获取认证后的账户标识。
         * @return 已保存的标识；没有账户时为默认值。
         */
        [[nodiscard]] auto AccountId() const noexcept
            -> Prism::AccountId
        {
            return AccountId_;
        }

        /**
         * @brief 获取认证后的身份文本。
         * @return 借用视图；身份变更或连接销毁后失效。
         */
        [[nodiscard]] auto Identity() const noexcept
            -> std::string_view
        {
            return Identity_;
        }

        /**
         * @brief 精确分段读取（供包连接复用预读缓冲）
         * @param Buffer 借用的输出缓冲，须保持有效至协程结束。
         * @return 等待读取结束；失败或未读满返回 true，否则返回 false。
         */
        [[nodiscard]] auto ReadExact(std::span<std::uint8_t> Buffer)
            -> Net::awaitable<bool>
        {
            const auto Result = co_await ReadExactIo(Buffer);
            co_return Result.Failure.Failed() || Result.Bytes != Buffer.size();
        }

    private:
        /**
         * @brief 从预读缓冲消费转发前缀。
         * @param Buffer 接收前缀的缓冲。
         * @return 复制的字节数；缓冲为空或没有预读数据时为零。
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
         * @brief 获取可用于直通转发的底层载体。
         * @return 握手完成且请求为 TCP 或 MUX 时返回底层句柄；条件不符或底层为空时返回空句柄。
         */
        [[nodiscard]] auto AcquireTransferNext() noexcept
            -> SharedIoCarrier override
        {
            if (!Handshaken_ || (Parsed_.Cmd != Command::Tcp && Parsed_.Cmd != Command::Mux)) return {};
            return NextLayer_;
        }

        /**
         * @brief 获取当前预读数据及读取终态的快照。
         * @return 含借用缓冲视图的快照；缓冲更新或连接销毁后不得继续使用该视图。
         */
        [[nodiscard]] auto SnapshotTransferRead() const noexcept
            -> std::optional<TransferReadState> override
        {
            return TransferReadState{std::as_bytes(std::span(Buf_.data(), Used_)),
                ReadTerminal_.value_or(Prism::Fault::Failure{}), TransferTerminalDelivery::WithLastPrefix};
        }

        /** @brief 清除已经移交的预读字节和读取终态。 */
        auto CommitTransferRead() noexcept
            -> void override
        {
            Buf_.clear();
            Used_ = 0;
            ReadTerminal_.reset();
        }

        /**
         * @brief 消费预读缓冲或交付已记录的读取终态。
         * @param Buffer 接收预读字节的缓冲。
         * @return 复制的字节数和结果；预读耗尽时附带已记录的终态，无预读和终态时返回 InvalidArgument。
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
        [[nodiscard]] auto ReadAddressBody(Address &Output)
            -> Net::awaitable<Error>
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

        /**
         * @brief 精确读取协议字段并保留同次读取终态。
         * @param Buffer 借用的输出缓冲，须保持有效至协程结束。
         * @return 等待读取结束，返回字节数和读取结果。
         * @note 字段完整时先返回字节，终态留给后续读取。
         */
        [[nodiscard]] auto ReadExactIo(std::span<std::uint8_t> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            if (Buffer.empty())
            {
                co_return Prism::IoResult{};
            }
            auto Result = co_await Prism::IoCarrier::ReadExact(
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

        /** @brief 共享持有的上游传输。 */
        SharedIoCarrier NextLayer_;
        /** @brief 用于握手认证或校验的 UUID。 */
        std::array<std::uint8_t, UuidLen> Uuid_;
        /** @brief 可选的共享认证器。 */
        Prism::SharedAuthenticator AuthOwner_{};
        /** @brief 协议认证取得的账户租约。 */
        Prism::Account::AccountLease AuthLease_{};
        /** @brief 保存的账户标识。 */
        Prism::AccountId AccountId_{};
        /** @brief 保存的身份文本。 */
        std::string Identity_{};
        /** @brief 服务端握手解析的请求。 */
        RequestHeader Parsed_;
        /** @brief 连接内存策略。 */
        Memory Mem_;
        /** @brief 握手读取后保留的载荷字节。 */
        typename Memory::template Buffer<std::uint8_t> Buf_{Mem_.Arena()};
        /** @brief 预读缓冲中的有效字节数。 */
        std::size_t Used_{0};
        /** @brief 已记录的读取终态。 */
        std::optional<Prism::Fault::Failure> ReadTerminal_{};
        /** @brief 是否已完成握手。 */
        bool Handshaken_{false};
    };


    /// 流连接共享指针
    using SharedConn = std::shared_ptr<Conn<>>;

    static_assert(Prism::IoCarrierLike<Conn<>>);

} // namespace Prism::Vless

#include <Prism/Protocols/Vless/Handshake.hpp>
