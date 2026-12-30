/**
 * @file Session.hpp
 * @brief Restls 会话连接对象（IoTransport 装饰器）
 * @details 会话初始化后使用认证记录承载数据。
 * @note 实例非线程安全，应在同一协程或线程内使用
 */

#pragma once
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Handling.hpp>
#include <Prism/Infra/Memory/Container.hpp>
#include <Prism/Infra/Memory/Pointer.hpp>
#include <Prism/Network/Transport/IoAdapter.hpp>
#include <Prism/Protocols/Common/IoBridge.hpp>
#include <Prism/Protocols/Restls.hpp>
#include <Prism/Protocols/Restls/Records.hpp>
#include <Prism/Protocols/Restls/WireIo.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Restls::Detail
{

    /**
     * @brief 以认证记录承载数据的 Restls 连接装饰器。
     * @details 共享持有底层载体。
     * @tparam Memory 对外暴露的内存策略类型，默认为 SessionResource<>。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    class RestlsSession : public Prism::Transport::LayeredTransport
    {
    public:
        /** @brief 对外暴露的内存策略类型。 */
        using MemoryType = Memory;

        /**
         * @brief 创建 Restls 载体。
         * @param Upstream 按值移交的底层载体共享句柄。
         * @param Password 用于派生认证密钥的密码。
         * @param PendingReadTerminal 读取记录前优先交付的底层终态；可为空。
         */
        explicit RestlsSession(SharedIoTransport Upstream, std::string Password,
            std::optional<Failure> PendingReadTerminal = {})
            : Prism::Transport::LayeredTransport(std::move(Upstream)), Password_(std::move(Password)),
              PendingReadTerminal_(std::move(PendingReadTerminal))
        {
        }

        /**
         * @brief 初始化客户端方向的记录状态。
         * @param ServerRandom 32 字节服务端随机数；初始化返回前保持有效。
         * @return 等待本地初始化结束；失败返回 NotOpen 或 BadLength。
         * @note 仅初始化状态，不发送 wire 数据。
         */
        [[nodiscard]] auto WriteHandshake(std::span<const std::uint8_t> ServerRandom)
            -> Net::awaitable<Result<void>>
        {
            co_return Initialize(ServerRandom, FlowDirection::ToServer, {});
        }

        /**
         * @brief 初始化客户端记录状态并保存首个 ClientFinished。
         * @param ServerRandom 32 字节服务端随机数；初始化返回前保持有效。
         * @param ClientFinished 首个客户端加密记录；内容会在返回前复制。
         * @return 等待本地初始化结束；失败返回 NotOpen 或 BadLength。
         * @note 仅初始化状态，不发送 wire 数据。
         */
        [[nodiscard]] auto WriteHandshake(std::span<const std::uint8_t> ServerRandom,
            std::span<const std::uint8_t> ClientFinished)
            -> Net::awaitable<Result<void>>
        {
            co_return Initialize(ServerRandom, FlowDirection::ToServer, ClientFinished);
        }

        /**
         * @brief 初始化服务端方向的记录状态。
         * @param ServerRandom 32 字节服务端随机数；初始化返回前保持有效。
         * @return 等待本地初始化结束；失败返回 NotOpen 或 BadLength。
         * @note 仅初始化状态，不发送 wire 数据。
         */
        [[nodiscard]] auto ReadHandshake(std::span<const std::uint8_t> ServerRandom)
            -> Net::awaitable<Result<void>>
        {
            co_return Initialize(ServerRandom, FlowDirection::ToClient, {});
        }

        /**
         * @brief 初始化服务端记录状态并保存首个 ClientFinished。
         * @param ServerRandom 32 字节服务端随机数；初始化返回前保持有效。
         * @param ClientFinished 首个客户端加密记录；内容会在返回前复制。
         * @return 等待本地初始化结束；失败返回 NotOpen 或 BadLength。
         * @note 仅初始化状态，不发送 wire 数据。
         */
        [[nodiscard]] auto ReadHandshake(std::span<const std::uint8_t> ServerRandom,
            std::span<const std::uint8_t> ClientFinished)
            -> Net::awaitable<Result<void>>
        {
            co_return Initialize(ServerRandom, FlowDirection::ToClient, ClientFinished);
        }

        /**
         * @brief 启用 TLS 1.3 加密关闭记录的兼容识别。
         * @note 首条记录后，认证失败的 19 字节应用记录按 UnexpectedEof 交付。
         */
        auto AllowTls13EncryptedCloseNotify() noexcept
            -> void
        {
            Tls13EncryptedCloseNotify_ = true;
        }

        /**
         * @brief 读取并解析至多一帧应用记录。
         * @param[out] Buffer 接收明文的部分读取缓冲，须保持有效至协程结束。
         * @return 等待读取返回字节数与 Fault 映射后的错误。
         * @note 控制响应帧不会产生明文，循环继续至数据或失败；调用方须保持本对象存活至协程完成。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 将输入封装为至多一条应用记录并完整写出。
         * @param Buffer 待写输入；复制完成前保持有效且不变。
         * @return 等待写入返回记录的字节数与 Fault 映射后的错误。
         * @note 调用方须保持本对象存活至协程完成。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 在连接执行器上提交部分读取。
         * @param[out] Buffer 接收明文；须保持有效至 Handler 执行。
         * @param Handler 接收一次实际字节数和读取结果。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::Protocols::StartPartialRead(
                Prism::Protocols::PartialReadInput<RestlsSession>{Owner(), Buffer, Executor()},
                std::move(Handler));
        }

        /**
         * @brief 在连接执行器上提交部分写入。
         * @param Buffer 待写输入；须保持有效且不变至 Handler 执行。
         * @param Handler 接收一次实际字节数和写入结果。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::Protocols::StartPartialWrite(
                Prism::Protocols::PartialWriteInput<RestlsSession>{Owner(), Buffer, Executor()},
                std::move(Handler));
        }

        /**
         * @brief 重置握手状态并请求关闭底层载体。
         * @return 成功表示关闭命令已受理；失败返回底层错误。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Handshaken_ = false;
            if (WriteGate_)
            {
                WriteGate_->cancel();
            }
            return LayeredTransport::OnClose();
        }

        /**
         * @brief 获取底层载体。
         * @return 借用指针；没有载体时为空，本对象持有载体期间有效。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport* override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 获取只读的底层载体。
         * @return 借用指针；没有载体时为空，本对象持有载体期间有效。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport* override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 移交本对象持有的底层载体句柄。
         * @return 底层载体的共享句柄；没有载体或已移交时为空。
         */
        [[nodiscard]] auto Release()
            -> SharedIoTransport override
        {
            Handshaken_ = false;
            return std::move(NextLayer_);
        }

        /**
         * @brief 获取初始化时派生的密钥。
         * @return 密钥的借用引用；本对象存活期间有效，重新初始化会更新其内容。
         */
        [[nodiscard]] auto Secret() const
            -> const std::array<std::uint8_t, 32>&
        {
            return Secret_;
        }

    private:
        /**
         * @brief 获取当前会话的派生类型共享句柄。
         * @return 指向本对象的共享指针；调用前须已由共享指针管理。
         */
        [[nodiscard]] auto Owner()
            -> std::shared_ptr<RestlsSession>
        {
            return std::static_pointer_cast<RestlsSession>(IoTransport::shared_from_this());
        }

        /**
         * @brief 从已解析明文缓冲复制待交付数据。
         * @param[out] Buffer 接收明文的部分读取缓冲。
         * @return 存在待交付数据时返回复制字节数，否则返回空。
         */
        [[nodiscard]] auto DrainPendingRead(std::span<std::byte> Buffer)
            -> std::optional<std::size_t>
        {
            if (PendingReadOffset_ >= PendingReadPayload_.size())
            {
                return std::nullopt;
            }
            const auto Count = (std::min)(Buffer.size(), PendingReadPayload_.size() - PendingReadOffset_);
            std::memcpy(Buffer.data(), PendingReadPayload_.data() + PendingReadOffset_, Count);
            PendingReadOffset_ += Count;
            if (PendingReadOffset_ == PendingReadPayload_.size())
            {
                PendingReadPayload_.clear();
                PendingReadOffset_ = 0;
            }
            return Count;
        }

        /**
         * @brief 将一条完整底层 TLS 记录读入复用读缓冲。
         * @return 等待记录读取结束；成功无值，失败返回分类和进度。
         * @note 完整载荷后的终态留到下一次读取交付。
         */
        [[nodiscard]] auto ReadFrameInto()
            -> Net::awaitable<Result<void>>
        {
            co_return co_await ReadRecordWireInto(NextLayer_, ReadWireBuffer_, PendingReadTerminal_);
        }

        /**
         * @brief 解析并认证一条应用记录。
         * @param Wire 完整 wire 记录的借用视图。
         * @param[out] Output 接收借用自 Wire 的明文帧视图。
         * @return 成功返回 None；失败返回对应协议错误。
         * @note 认证失败时会尝试相邻计数器并更新读计数器。
         */
        [[nodiscard]] auto DecodeDataFrame(std::span<const std::uint8_t> Wire, DecodedFrameView& Output)
            -> Error;

        /**
         * @brief 消费控制命令并推进读取状态。
         * @param Frame 已认证记录的视图。
         * @param[out] Buffer 接收直写明文的调用方输出缓冲。
         * @return 等待响应发送与状态更新结束；成功返回直接写入 Buffer 的字节数。
         * @note 响应成功后才递增计数器并清除 ClientFinished。
         */
        [[nodiscard]] auto ConsumeDataFrame(DecodedFrameView Frame, std::span<std::byte> Buffer)
            -> Net::awaitable<Result<std::size_t>>;

        /** @brief 串行化数据写与控制响应写的异步令牌通道。 */
        using WriteGateChannel = Net::experimental::channel<void(boost::system::error_code)>;

        /** @brief 持有当前写入独占权，析构时自动归还令牌。 */
        class WriteTurnGuard final
        {
        public:
            /**
             * @brief 接管已获取的写入通道令牌。
             * @param Gate 借用的写入通道；存活期间须有效。
             */
            explicit WriteTurnGuard(WriteGateChannel* Gate) noexcept : Gate_(Gate)
            {
            }

            /**
             * @brief 移交写入独占权。
             * @param Other 被移交的守卫。
             */
            WriteTurnGuard(WriteTurnGuard&& Other) noexcept : Gate_(std::exchange(Other.Gate_, nullptr))
            {
            }

            /** @brief 归还写入令牌，允许下一条写帧继续。 */
            ~WriteTurnGuard() noexcept
            {
                if (Gate_ != nullptr)
                {
                    (void)Gate_->try_send(boost::system::error_code{});
                }
            }

            /**
             * @brief 禁止复制写守卫。
             * @param 1 不可复制的守卫。
             */
            WriteTurnGuard(const WriteTurnGuard&) = delete;

            /**
             * @brief 禁止复制赋值。
             * @param 1 不可复制的守卫。
             * @return 此操作已禁用。
             */
            auto operator=(const WriteTurnGuard&) -> WriteTurnGuard& = delete;

            /**
             * @brief 禁止移动赋值。
             * @param 1 不可移动赋值的守卫。
             * @return 此操作已禁用。
             */
            auto operator=(WriteTurnGuard&&) -> WriteTurnGuard& = delete;

        private:
            /** @brief 借用的写串行通道；为空表示已移出。 */
            WriteGateChannel* Gate_{nullptr};
        };

        /**
         * @brief 获取写路径独占权，防止数据写与控制响应写交错。
         * @return 成功返回持有写入令牌的守卫；取消或未打开时返回对应失败。
         */
        [[nodiscard]] auto AcquireWriteTurn()
            -> Net::awaitable<Result<WriteTurnGuard>>
        {
            if (!WriteGate_)
            {
                co_return std::unexpected(ProtocolFailure(Error::NotOpen));
            }
            boost::system::error_code GateError;
            co_await WriteGate_->async_receive(Net::redirect_error(Net::use_awaitable, GateError));
            if (GateError)
            {
                const auto Native = static_cast<std::error_code>(GateError);
                co_return std::unexpected(Failure{Prism::Fault::ToCode(Native), Native, 0});
            }
            WriteTurnGuard Guard{&*WriteGate_};
            if (!NextLayer_ || !Handshaken_)
            {
                co_return std::unexpected(ProtocolFailure(Error::NotOpen));
            }
            co_return std::move(Guard);
        }

        /**
         * @brief 发送一条响应控制记录。
         * @return 等待整帧写出结束；失败返回构帧或写入错误。
         * @note 仅在获取写串行令牌且整帧写成功后递增写计数器。
         */
        [[nodiscard]] auto SendResponseControl()
            -> Net::awaitable<Result<void>>
        {
            auto WriteTurn = co_await AcquireWriteTurn();
            if (!WriteTurn)
            {
                co_return std::unexpected(WriteTurn.error());
            }
            const blake3_hasher* ResponseBaseHasher = &ReadBaseHasher_;
            if (WriteDirection_ == FlowDirection::ToClient)
            {
                ResponseBaseHasher = &WriteBaseHasher_;
            }
            std::vector<std::uint8_t> Wire;
            const auto BuildError = BuildFrameInto(
                FrameOptions{.Secret = Secret_,
                    .ServerRandom = ServerRandom_,
                    .Direction = FlowDirection::ToClient,
                    .Counter = WriteCounter_,
                    .ClientFinished = {},
                    .Data = {},
                    .PaddingLength = 0,
                    .Command = CmdTypeResponse,
                    .CommandArgument = 1},
                Wire, ResponseBaseHasher);
            if (BuildError != Error::None)
            {
                co_return std::unexpected(ProtocolFailure(BuildError));
            }
            const auto Sent = co_await SendAll(Wire);
            if (!Sent)
            {
                co_return std::unexpected(Sent.error());
            }
            ++WriteCounter_;
            co_return Result<void>{};
        }

        /**
         * @brief 校验输入并初始化记录认证状态。
         * @param ServerRandom 32 字节服务端随机数；返回前保持有效。
         * @param WriteDirection 本端记录写方向。
         * @param ClientFinished 首个客户端加密记录；返回前复制，可为空。
         * @return 成功表示本地状态已重置；失败返回 NotOpen 或 BadLength。
         * @note 不执行远端 I/O，失败时保持未握手状态。
         */
        [[nodiscard]] auto Initialize(std::span<const std::uint8_t> ServerRandom,
            const FlowDirection WriteDirection, std::span<const std::uint8_t> ClientFinished)
            -> Result<void>
        {
            Handshaken_ = false;
            if (!NextLayer_)
            {
                return std::unexpected(ProtocolFailure(Error::NotOpen));
            }
            if (ServerRandom.size() != ServerRandom_.size())
            {
                return std::unexpected(ProtocolFailure(Error::BadLength));
            }
            Secret_ = DeriveSecret(Password_);
            std::copy(ServerRandom.begin(), ServerRandom.end(), ServerRandom_.begin());
            WriteDirection_ = WriteDirection;
            if (WriteDirection == FlowDirection::ToServer)
            {
                ReadDirection_ = FlowDirection::ToClient;
            }
            else
            {
                ReadDirection_ = FlowDirection::ToServer;
            }
            WriteBaseHasher_ = MakeDirectionBaseHasher(Secret_, ServerRandom_, WriteDirection_);
            ReadBaseHasher_ = MakeDirectionBaseHasher(Secret_, ServerRandom_, ReadDirection_);
            ClientFinished_.assign(ClientFinished.begin(), ClientFinished.end());
            ReadCounter_ = 0;
            WriteCounter_ = 0;
            ReadWireBuffer_.clear();
            WriteWireBuffer_.clear();
            PendingReadPayload_.clear();
            PendingReadOffset_ = 0;
            if (WriteGate_)
            {
                WriteGate_->close();
                WriteGate_.reset();
            }
            WriteGate_.emplace(Executor(), 1U);
            (void)WriteGate_->try_send(boost::system::error_code{});
            Handshaken_ = true;
            return {};
        }

        /**
         * @brief 经底层载体完整写出 wire。
         * @param Buffer 待写字节；等待结束前保持有效且不变。
         * @return 等待全量写入结束；成功无值，失败返回分类错误。
         */
        [[nodiscard]] auto SendAll(std::span<const std::uint8_t> Buffer)
            -> Net::awaitable<Result<void>>
        {
            return SendAllWire(NextLayer_, Buffer);
        }

        /** @brief 用于派生认证密钥的密码。 */
        std::string Password_;
        /** @brief 由密码派生的 32 字节认证密钥。 */
        std::array<std::uint8_t, 32> Secret_{};
        /** @brief 握手保存的 32 字节服务端随机数。 */
        std::array<std::uint8_t, 32> ServerRandom_{};
        /** @brief 握手后预计算的写方向 BLAKE3 前缀状态。 */
        blake3_hasher WriteBaseHasher_{};
        /** @brief 握手后预计算的读方向 BLAKE3 前缀状态。 */
        blake3_hasher ReadBaseHasher_{};
        /** @brief 首个客户端 Finished；首条 ToServer 记录成功后清空。 */
        std::vector<std::uint8_t> ClientFinished_;
        /** @brief 本端记录的写方向。 */
        FlowDirection WriteDirection_{FlowDirection::ToServer};
        /** @brief 本端记录的读方向。 */
        FlowDirection ReadDirection_{FlowDirection::ToClient};
        /** @brief 下一条读取记录的认证计数器。 */
        std::uint64_t ReadCounter_{0};
        /** @brief 下一条写入记录的认证计数器。 */
        std::uint64_t WriteCounter_{0};
        /** @brief 读路径复用的 wire 帧缓冲。 */
        std::vector<std::uint8_t> ReadWireBuffer_;
        /** @brief 写路径复用的 wire 帧缓冲。 */
        std::vector<std::uint8_t> WriteWireBuffer_;
        /** @brief 已解析但尚未交付的明文载荷。 */
        std::vector<std::uint8_t> PendingReadPayload_;
        /** @brief 尚未交付明文的读取游标。 */
        std::size_t PendingReadOffset_{0};
        /** @brief 完整记录后保留、优先复用的底层终态。 */
        std::optional<Failure> PendingReadTerminal_;
        /** @brief 串行化数据写和控制响应帧写的异步令牌通道。 */
        std::optional<WriteGateChannel> WriteGate_;
        /** @brief 本地记录认证状态是否已初始化。 */
        bool Handshaken_{false};
        /** @brief 是否启用 TLS 1.3 加密关闭记录兼容识别。 */
        bool Tls13EncryptedCloseNotify_{false};
    };

    /** @brief 使用默认内存策略的共享 Restls 连接。 */
    using SharedRestlsSession = std::shared_ptr<RestlsSession<>>;

    static_assert(Prism::IoTransportLike<RestlsSession<>>);

} // namespace Prism::Restls::Detail

#include <Prism/Protocols/Restls/FrameIo.hpp>
