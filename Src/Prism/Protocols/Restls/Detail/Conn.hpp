/**
 * @file Conn.hpp
 * @brief Restls 会话连接对象（IoCarrier 装饰器）
 * @details 会话初始化后使用认证记录承载数据。
 * @note 实例非线程安全，应在同一协程或线程内使用
 */

#pragma once
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Handling.hpp>
#include <Prism/Foundation/Memory/Container.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Protocols/Restls/Detail/Codec.hpp>
#include <Prism/Protocols/Restls/Types.hpp>
#include <Prism/Protocols/Restls/Detail/WireIo.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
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
    class Conn : public Prism::IoCarrier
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
        explicit Conn(SharedIoCarrier Upstream, std::string Password,
                      std::optional<Failure> PendingReadTerminal = {})
            : Prism::IoCarrier(
                  [&Upstream]() -> Net::any_io_executor
                  {
                      if (Upstream)
                      {
                          return Upstream->Executor();
                      }
                      return {};
                  }()),
              NextLayer_(std::move(Upstream)), Password_(std::move(Password)),
              PendingReadTerminal_(std::move(PendingReadTerminal))
        {
        }

        /**
         * @brief 获取底层载体的执行器。
         * @return 底层载体存在时返回其执行器，否则返回基类执行器。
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

    private:
        /**
         * @brief 读取并解码至多一帧应用记录。
         * @param[out] Buffer 接收明文的部分读取缓冲。
         * @return 等待读取返回字节数与 Fault 映射后的错误。
         * @note 控制响应帧不会产生明文，循环继续至数据或失败。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 将输入封装为至多一条应用记录并完整写出。
         * @param Buffer 待写输入；复制完成前保持有效且不变。
         * @return 等待写入返回记录的字节数与 Fault 映射后的错误。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

    public:
        /**
         * @brief 在连接执行器上提交部分读取。
         * @param[out] Buffer 接收明文；须保持有效至 Handler 执行。
         * @param Handler 接收一次实际字节数和读取结果。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<RestlsReadWork>(
                RestlsRead{std::static_pointer_cast<Conn>(IoCarrier::shared_from_this()), Buffer},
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
            Initiate<RestlsWriteWork>(
                RestlsWrite{std::static_pointer_cast<Conn>(IoCarrier::shared_from_this()), Buffer},
                std::move(Handler));
        }

        /**
         * @brief 将写半关闭请求转交底层载体。
         * @param Handler 接收一次写半关闭结果。
         * @note 读方向仍可用；没有底层载体时经连接执行器报告 IoError。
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
         * @brief 重置握手状态并请求关闭底层载体。
         * @return 成功表示关闭命令已受理；失败返回底层错误。
         * @note 没有载体时直接成功，真实退出仍须等待活动排空。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Handshaken_ = false;
            if (NextLayer_)
            {
                return NextLayer_->Close();
            }
            return {};
        }

        /**
         * @brief 请求取消底层载体的挂起操作。
         * @return 成功表示取消命令已受理；失败返回底层错误。
         * @note 没有载体时直接成功，在途操作仍须等待结束。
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

        /** @brief 保存一次部分读取的连接与缓冲借用。 */
        struct RestlsRead final
        {
            /** @brief 保持本次读取连接存活直至组合操作结束。 */
            std::shared_ptr<Conn> Owner;
            /** @brief 接收明文的输出缓冲借用。 */
            std::span<std::byte> Buffer;
        };

        /** @brief 保存一次部分写入的连接与缓冲借用。 */
        struct RestlsWrite final
        {
            /** @brief 保持本次写入连接存活直至组合操作结束。 */
            std::shared_ptr<Conn> Owner;
            /** @brief 待写内容的输入缓冲借用。 */
            std::span<const std::byte> Buffer;
        };

        /** @brief 在连接执行器上执行 ReSTLS 读取。 */
        struct RestlsReadWork final
        {
            /**
             * @brief 在连接执行器上执行一次部分读取。
             * @tparam State Asio 组合操作状态类型。
             * @param[in,out] Operation 当前组合操作状态。
             * @param Input 保持连接与读取缓冲的组合输入。
             * @note 空 Owner 经组合完成报告 InvalidArgument。
             */
            template <class State>
            auto operator()(State Operation, RestlsRead Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                if (!Input.Owner)
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                const auto Result = co_await Net::co_spawn(
                    Input.Owner->Executor(), Input.Owner->ReadPartial(Input.Buffer), Net::deferred);
                co_return std::tuple{Result};
            }
        };

        /** @brief 在连接执行器上执行 ReSTLS 写入。 */
        struct RestlsWriteWork final
        {
            /**
             * @brief 在连接执行器上执行一次部分写入。
             * @tparam State Asio 组合操作状态类型。
             * @param[in,out] Operation 当前组合操作状态。
             * @param Input 保持连接与写入缓冲的组合输入。
             * @note 空 Owner 经组合完成报告 InvalidArgument。
             */
            template <class State>
            auto operator()(State Operation, RestlsWrite Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                if (!Input.Owner)
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                const auto Result = co_await Net::co_spawn(
                    Input.Owner->Executor(), Input.Owner->WritePartial(Input.Buffer), Net::deferred);
                co_return std::tuple{Result};
            }
        };

        /**
         * @brief 在连接执行器上启动一次组合 I/O。
         * @tparam Work 执行组合操作的协程工作类型。
         * @tparam Input 按值交给工作类型的操作输入。
         * @param Value 含 owner 和缓冲借用的操作输入。
         * @param Handler 接收一次 IoResult 的完成回调。
         * @note 缓冲借用持续至 Handler 开始执行。
         */
        template <class Work, class Input>
        auto Initiate(Input Value, Completion Handler)
            -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()), Handler, std::move(Value));
        }

        /**
         * @brief 获取底层载体。
         * @return 借用指针；没有载体时为空，本对象持有载体期间有效。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier* override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 获取只读的底层载体。
         * @return 借用指针；没有载体时为空，本对象持有载体期间有效。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier* override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 移交本对象持有的底层载体句柄。
         * @return 底层载体的共享句柄；没有载体或已移交时为空。
         */
        [[nodiscard]] auto Release()
            -> SharedIoCarrier override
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
         * @brief 从已解码明文缓冲复制待交付数据。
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
         * @brief 读取一条完整底层 TLS 记录。
         * @return 等待记录读取结束；成功返回拥有的 wire 字节。
         * @note 完整载荷后的终态留到下一次读取交付。
         */
        [[nodiscard]] auto ReadFrame()
            -> Net::awaitable<Result<std::vector<std::uint8_t>>>
        {
            co_return co_await ReadRecordWire(NextLayer_, PendingReadTerminal_);
        }

        /**
         * @brief 解码并认证一条应用记录。
         * @param Wire 完整 wire 记录的借用视图。
         * @return 成功返回 None 和帧；失败返回错误和空帧。
         * @note 认证失败时会尝试相邻计数器并更新读计数器。
         */
        [[nodiscard]] auto DecodeDataFrame(const std::vector<std::uint8_t>& Wire)
            -> std::pair<Error, DecodedFrame>;

        /**
         * @brief 消费控制命令并推进读取状态。
         * @param Frame 按值移交的已认证记录。
         * @return 等待响应发送与状态更新结束；失败返回首因。
         * @note 响应成功后才递增计数器并清除 ClientFinished。
         */
        [[nodiscard]] auto ConsumeDataFrame(DecodedFrame Frame)
            -> Net::awaitable<Result<void>>;

        /**
         * @brief 发送一条响应控制记录。
         * @return 等待整帧写出结束；失败返回构帧或写入错误。
         * @note 仅在整帧写成功后递增写计数器。
         */
        [[nodiscard]] auto SendResponseControl()
            -> Net::awaitable<Result<void>>
        {
            const auto [BuildError, Wire] = BuildFrame(FrameOptions{.Secret = Secret_,
                                                                    .ServerRandom = ServerRandom_,
                                                                    .Direction = FlowDirection::ToClient,
                                                                    .Counter = WriteCounter_,
                                                                    .ClientFinished = {},
                                                                    .Data = {},
                                                                    .PaddingLength = 0,
                                                                    .Command = CmdTypeResponse,
                                                                    .CommandArgument = 1});
            if (BuildError != Error::None)
            {
                co_return std::unexpected(ProtocolFailure(BuildError));
            }
            const auto Sent = co_await SendAll(Wire);
            if (!Sent)
                co_return std::unexpected(Sent.error());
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
                                      const FlowDirection WriteDirection,
                                      std::span<const std::uint8_t> ClientFinished)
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
            ClientFinished_.assign(ClientFinished.begin(), ClientFinished.end());
            ReadCounter_ = 0;
            WriteCounter_ = 0;
            PendingReadPayload_.clear();
            PendingReadOffset_ = 0;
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

        /** @brief 本次会话共享持有的底层载体句柄。 */
        SharedIoCarrier NextLayer_;
        /** @brief 用于派生认证密钥的密码。 */
        std::string Password_;
        /** @brief 由密码派生的 32 字节认证密钥。 */
        std::array<std::uint8_t, 32> Secret_{};
        /** @brief 握手保存的 32 字节服务端随机数。 */
        std::array<std::uint8_t, 32> ServerRandom_{};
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
        /** @brief 已解码但尚未交付的明文载荷。 */
        std::vector<std::uint8_t> PendingReadPayload_;
        /** @brief 尚未交付明文的读取游标。 */
        std::size_t PendingReadOffset_{0};
        /** @brief 完整记录后保留、优先复用的底层终态。 */
        std::optional<Failure> PendingReadTerminal_;
        /** @brief 本地记录认证状态是否已初始化。 */
        bool Handshaken_{false};
        /** @brief 是否启用 TLS 1.3 加密关闭记录兼容识别。 */
        bool Tls13EncryptedCloseNotify_{false};
    };

    /** @brief 使用默认内存策略的共享 Restls 连接。 */
    using SharedConn = std::shared_ptr<Conn<>>;

    static_assert(Prism::IoCarrierLike<Conn<>>);

} // namespace Prism::Restls::Detail

#include <Prism/Protocols/Restls/Detail/RestOps.hpp>
