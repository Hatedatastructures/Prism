/**
 * @file Packet.hpp
 * @brief Tuic UDP 包连接对象（IoTransport 装饰器）
 * @details 在包或流载体上构建解析 TUIC packet。
 * @note 关联标识由调用方提供；本对象维护 packet ID。
 */

#pragma once
#include <Prism/Infra/ByteSpan.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Memory/Container.hpp>
#include <Prism/Infra/Memory/Pointer.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/Tuic/Packet/Fragment.hpp>
#include <Prism/Protocols/Proxy/Tuic/Packet/Receive.hpp>
#include <Prism/Protocols/Proxy/Tuic/Types.hpp>
#include <Prism/Protocols/Proxy/Tuic/Wire.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <memory_resource>
#include <optional>
#include <span>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

namespace Prism::Tuic
{
    /**
     * @class Dgram
     * @brief 在底层载体上构建与解析 TUIC packet 帧。
     * @tparam Memory 缓冲使用的会话内存策略。
     * @details 与调用方共享底层载体所有权。
     * @note QUIC 提供者可由 MakeDgram 创建包连接。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    class Dgram : public Prism::IoTransport
    {
    public:
        /**
         * @brief 构造函数（工厂调用）
         * @param Upstream 底层包或已认证 QUIC 数据流，按值接收共享所有权。
         */
        explicit Dgram(SharedIoTransport Upstream)
            : Prism::IoTransport(
                  [&]() -> Net::any_io_executor
                  {
                      if (Upstream)
                      {
                          return Upstream->Executor();
                      }
                      return {};
                  }()),
              NextLayer_(std::move(Upstream))
        {
        }

        /**
         * @brief 获取执行器。
         * @return 底层执行器；没有底层传输时返回基类执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            if (!NextLayer_)
            {
                return Prism::IoTransport::Executor();
            }
            return NextLayer_->Executor();
        }

        /**
         * @brief 获取传输类型。
         * @return 返回 Udp。
         */
        [[nodiscard]] auto TransportType() const noexcept
            -> Type override
        {
            return Type::Udp;
        }

        /**
         * @brief 发送一个 UDP 包（WriteTo 语义）
         * @param Request 按值转移的 association、帧内地址和载荷。
         * @return 等待发送结束；成功返回空失败值，失败保留底层取消和原生错误。
         * @note 调用方须持有本对象直到完成，并从串行 executor/strand 驱动连接状态；
         * 流载体上的完整发送须串行，重叠写入尚无仲裁。取消和最终关闭由连接 owner 负责，
         * 本操作不执行半关闭。每次调用拥有独立地址与 wire 小缓冲，并在操作完成前由协程持有。
         */
        [[nodiscard]] auto AsyncSendTo(DatagramSendRequest Request)
            -> Net::awaitable<Prism::Fault::Failure>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            co_await DispatchToExecutor();
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
            {
                co_return Prism::Fault::Failure{Prism::Fault::Code::Canceled};
            }
            if (CloseDelivered_.load(std::memory_order_acquire))
            {
                co_return Detail::DatagramProtocolFailure(Error::IoError);
            }
            const auto Transport = NextLayer_;
            if (!Transport)
            {
                co_return Detail::DatagramProtocolFailure(Error::NotOpen);
            }
            if (Request.Payload.size() > Detail::MaxUdpPayloadSize)
            {
                co_return Detail::DatagramProtocolFailure(Error::BadLength);
            }
            std::array<std::uint8_t, Detail::MaxAddressWireSize> AddressStorage;
            std::pmr::monotonic_buffer_resource AddressResource(AddressStorage.data(), AddressStorage.size(),
                std::pmr::new_delete_resource());
            typename Memory::template Buffer<std::uint8_t> AddressWire{&AddressResource};
            AddressWire.reserve(AddressStorage.size());
            std::array<std::uint8_t, Detail::MaxDatagramFrameSize> WireStorage;
            std::pmr::monotonic_buffer_resource WireResource(WireStorage.data(), WireStorage.size(),
                std::pmr::new_delete_resource());
            typename Memory::template Buffer<std::uint8_t> Wire{&WireResource};
            const bool DatagramTransport = Transport->TransportType() == Prism::IoTransport::Type::Udp;
            const auto Plan =
                Detail::BuildDatagramPlan(Detail::DatagramBuildRequest{Request.AssocId, PacketId_,
                                              Request.Destination, Request.Payload.size(), DatagramTransport},
                    AddressWire);
            if (!Plan)
            {
                co_return Detail::DatagramProtocolFailure(Plan.error());
            }
            const auto PacketId = PacketId_;
            PacketId_ = static_cast<std::uint16_t>(PacketId_ + 1U);
            Message MessageValue;
            MessageValue.Cmd = CmdPacket;
            MessageValue.AssocId = Request.AssocId;
            MessageValue.PktId = PacketId;
            MessageValue.FragTotal = Plan->FragTotal;
            MessageValue.dst = std::move(Request.Destination);
            std::size_t Offset = 0;
            for (std::size_t Index = 0; Index < Plan->FragTotal; ++Index)
            {
                const auto Capacity = [&]() -> std::size_t
                {
                    if (Index == 0U)
                    {
                        return Plan->FirstPayloadSize;
                    }
                    return Plan->LaterPayloadSize;
                }();
                const auto Count = (std::min)(Capacity, Request.Payload.size() - Offset);
                MessageValue.FragId = static_cast<std::uint8_t>(Index);
                MessageValue.Size = static_cast<std::uint16_t>(Count);
                Detail::BuildIntoImpl(
                    {MessageValue, std::span<const std::uint8_t>(Request.Payload).subspan(Offset, Count),
                        std::span<const std::uint8_t>(AddressWire)},
                    Wire);
                if (Wire.empty() || (DatagramTransport && Wire.size() > Detail::MaxDatagramFrameSize))
                {
                    co_return Detail::DatagramProtocolFailure(Error::BadLength);
                }

                std::size_t Done = 0;
                while (Done < Wire.size())
                {
                    const auto Remaining = Wire.size() - Done;
                    const auto Part = co_await Transport->WriteSome(
                        AsBytes(std::span<const std::uint8_t>(Wire).subspan(Done)));
                    if (Part.Failure.Failed())
                    {
                        co_return Part.Failure;
                    }
                    if (Part.Bytes > Remaining)
                    {
                        co_return Detail::DatagramProtocolFailure(Error::BadLength);
                    }
                    if (Part.Bytes == 0U || (DatagramTransport && Part.Bytes != Remaining))
                    {
                        co_return Detail::DatagramProtocolFailure(Error::IoError);
                    }
                    Done += Part.Bytes;
                }
                Offset += Count;
            }
            co_return Prism::Fault::Failure{};
        }

        /**
         * @brief 接收一个 UDP 包（ReadFrom 语义）
         * @param[out] Output 调用方借出至操作完成的拥有型结果；失败时不修改。
         * @return 等待接收结束；成功返回空失败值，失败保留原生错误身份。
         * @note 完整包先于同次读取观察到的终态交付。
         * @note 调用方须持有本对象与 Output 直到完成，并从串行 executor/strand
         * 驱动接收。取消和最终关闭由连接 owner 负责；本操作不执行半关闭。
         */
        [[nodiscard]] auto AsyncReceiveFrom(ReceivedDatagram& Output)
            -> Net::awaitable<Prism::Fault::Failure>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            co_await DispatchToExecutor();
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
            {
                co_return Prism::Fault::Failure{Prism::Fault::Code::Canceled};
            }
            if (CloseDelivered_.load(std::memory_order_acquire))
            {
                co_return Detail::DatagramProtocolFailure(Error::IoError);
            }
            if (PendingReceiveTerminal_)
            {
                const auto Failure = *PendingReceiveTerminal_;
                if (NextLayer_ && NextLayer_->TransportType() == Prism::IoTransport::Type::Udp)
                {
                    PendingReceiveTerminal_.reset();
                }
                co_return Failure;
            }
            const auto Transport = NextLayer_;
            if (!Transport)
            {
                co_return Detail::DatagramProtocolFailure(Error::NotOpen);
            }
            const auto DatagramBuffer = ReceiveDatagramBuffer();
            if (DatagramBuffer.empty())
            {
                co_return Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable};
            }
            Detail::DgramRx Receiver(Transport, DatagramBuffer);
            while (true)
            {
                auto Received = co_await Receiver.Receive();
                if (Received.TerminalAfter)
                {
                    PendingReceiveTerminal_ = Received.TerminalAfter;
                }
                if (!Received.Value)
                {
                    co_return Received.Value.error();
                }

                if (Received.Value->Cmd == CmdHeartbeat)
                {
                    if (PendingReceiveTerminal_)
                    {
                        const auto Failure = *PendingReceiveTerminal_;
                        if (Transport->TransportType() == Prism::IoTransport::Type::Udp)
                            PendingReceiveTerminal_.reset();
                        co_return Failure;
                    }
                    continue;
                }

                auto Complete = Reassembler_.Accept(std::move(*Received.Value));
                if (!Complete)
                {
                    co_return Detail::DatagramProtocolFailure(Complete.error());
                }
                if (!Complete->has_value())
                {
                    if (PendingReceiveTerminal_)
                    {
                        const auto Failure = *PendingReceiveTerminal_;
                        if (Transport->TransportType() == Prism::IoTransport::Type::Udp)
                        {
                            PendingReceiveTerminal_.reset();
                        }
                        co_return Failure;
                    }
                    continue;
                }
                auto Packet = std::move(**Complete);
                Output = ReceivedDatagram{Packet.AssocId, std::move(Packet.dst),
                    DatagramPayload(Packet.payload.begin(), Packet.payload.end())};
                co_return Prism::Fault::Failure{};
            }
        }

        /**
         * @brief 向底层载体转交读取。
         * @param Buffer 借用的输出缓冲，须保持有效至 Handler 开始执行。
         * @param Handler 接收读取进度和结果。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<DgramReadWork>(
                DgramRead{std::static_pointer_cast<Dgram>(IoTransport::shared_from_this()), Buffer},
                std::move(Handler));
        }

        /**
         * @brief 向底层载体转交写入。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至 Handler 开始执行。
         * @param Handler 接收写入进度和结果。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<DgramWriteWork>(
                DgramWrite{std::static_pointer_cast<Dgram>(IoTransport::shared_from_this()), Buffer},
                std::move(Handler));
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
                Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                    Prism::IoResult{0, {Prism::Fault::Code::IoError}});
                return;
            }
            NextLayer_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 请求关闭底层传输。
         * @return 底层关闭结果；没有底层传输时返回成功。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            if (NextLayer_)
            {
                const auto Closed = NextLayer_->Close();
                if (Closed)
                {
                    CloseDelivered_.store(true, std::memory_order_release);
                }
                return Closed;
            }
            CloseDelivered_.store(true, std::memory_order_release);
            return {};
        }

        /**
         * @brief 请求取消底层挂起操作。
         * @return 底层取消结果；没有底层传输时返回成功。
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
         * @brief 借用底层传输。
         * @return 底层指针；没有底层传输时为空。
         * @note 释放或销毁对象后需要另行保活底层传输。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport* override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 借用只读底层传输。
         * @return 底层指针；没有底层传输时为空。
         * @note 释放或销毁对象后需要另行保活底层传输。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport* override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 移出底层传输句柄。
         * @return 原共享句柄；没有底层传输时为空。
         */
        [[nodiscard]] auto Release()
            -> SharedIoTransport override
        {
            return std::move(NextLayer_);
        }

        /**
         * @brief 获取底层传输共享引用
         * @return 底层传输共享句柄；没有底层传输时为空。
         */
        [[nodiscard]] auto Stream() const noexcept
            -> SharedIoTransport
        {
            return NextLayer_;
        }

    private:
        /** @brief 携带包载体异步读取所需的对象和借用缓冲。 */
        struct DgramRead final
        {
            /** @brief 持有包载体。 */
            std::shared_ptr<Dgram> Owner;
            /** @brief 借用的读取缓冲。 */
            std::span<std::byte> Buffer;
        };

        /** @brief 携带包载体异步写入所需的对象和借用缓冲。 */
        struct DgramWrite final
        {
            /** @brief 持有包载体。 */
            std::shared_ptr<Dgram> Owner;
            /** @brief 借用的只读写入缓冲。 */
            std::span<const std::byte> Buffer;
        };

        /** @brief 在载体执行器上执行异步读取。 */
        struct DgramReadWork final
        {
            /**
             * @brief 配置操作并在载体执行器上执行读取。
             * @tparam State 组合操作状态类型。
             * @param Operation 按值接收的组合操作状态。
             * @param Input 持有载体并借用缓冲的输入。
             * @return 读取结果；输入缺少载体时返回 InvalidArgument。
             */
            template <class State>
            auto operator()(State Operation, DgramRead Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                if (!Input.Owner)
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                co_return std::tuple{co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->ReadPartial(Input.Buffer), Net::deferred)};
            }
        };

        /** @brief 在载体执行器上执行异步写入。 */
        struct DgramWriteWork final
        {
            /**
             * @brief 配置操作并在载体执行器上执行写入。
             * @tparam State 组合操作状态类型。
             * @param Operation 按值接收的组合操作状态。
             * @param Input 持有载体并借用缓冲的输入。
             * @return 写入结果；输入缺少载体时返回 InvalidArgument。
             */
            template <class State>
            auto operator()(State Operation, DgramWrite Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                if (!Input.Owner)
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                co_return std::tuple{co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->WritePartial(Input.Buffer), Net::deferred)};
            }
        };

        /**
         * @brief 以组合操作提交载体 I/O。
         * @tparam Work 执行读写的工作对象类型。
         * @tparam Input 持有载体并借用缓冲的输入类型。
         * @param Value 按值移交的工作输入。
         * @param Handler 接收 I/O 结果的完成处理器。
         */
        template <class Work, class Input>
        auto Initiate(Input Value, Completion Handler)
            -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()), Handler, std::move(Value));
        }

        /**
         * @brief 切到连接 executor 后透传真实部分读；上游已释放返回确定失败码。
         * @param Buffer 借用的输出缓冲，须保持有效至协程结束。
         * @return 等待读取结束，返回实际字节数和结果；没有底层载体时返回 IoError。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            co_await DispatchToExecutor();
            if (!NextLayer_)
            {
                co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
            }
            co_return co_await NextLayer_->ReadSome(Buffer);
        }

        /**
         * @brief 切到连接 executor 后透传真实部分写；上游已释放返回确定失败码。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至协程结束。
         * @return 等待写入结束，返回实际字节数和结果；没有底层载体时返回 IoError。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            co_await DispatchToExecutor();
            if (!NextLayer_)
            {
                co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
            }
            co_return co_await NextLayer_->WriteSome(Buffer);
        }

        /**
         * @brief 存在底层载体时切换到其执行器。
         * @return 等待切换结束；没有底层载体时直接结束。
         */
        [[nodiscard]] auto DispatchToExecutor()
            -> Net::awaitable<void>
        {
            if (NextLayer_)
            {
                co_await Net::dispatch(NextLayer_->Executor(), Net::use_awaitable);
            }
        }

        /**
         * @brief 首次接收时分配连接级缓冲，并跨 packet 复用至 owner 销毁。
         * @return 65536 字节的借用视图；分配失败时为空，视图随 owner 销毁失效。
         */
        [[nodiscard]] auto ReceiveDatagramBuffer() noexcept
            -> std::span<std::uint8_t>
        {
            try
            {
                if (!ReceiveDatagramBuffer_)
                {
                    ReceiveDatagramBuffer_ = std::make_unique<std::array<std::uint8_t, 65536>>();
                }
                return std::span<std::uint8_t>(*ReceiveDatagramBuffer_);
            }
            catch (...)
            {
                return {};
            }
        }

        /** @brief 共享持有的底层传输。 */
        SharedIoTransport NextLayer_;
        /** @brief 延迟创建并复用于后续接收的包缓冲。 */
        std::unique_ptr<std::array<std::uint8_t, 65536>> ReceiveDatagramBuffer_{};
        /** @brief 下一个 UDP 包标识，从零开始。 */
        std::uint16_t PacketId_{0};
        /** @brief 跨 packet 保存分片的 TUIC 重组器。 */
        Detail::DatagramReassembler Reassembler_;
        /** @brief 待交付的载体终态；流载体保留，包载体交付一次。 */
        std::optional<Prism::Fault::Failure> PendingReceiveTerminal_{};
        /** @brief 最终关闭是否已交付，后续包操作据此拒绝。 */
        std::atomic<bool> CloseDelivered_{false};
    };

    /** @brief 包连接的默认共享指针。 */
    using SharedDgram = std::shared_ptr<Dgram<>>;

    static_assert(Prism::IoTransportLike<Dgram<>>);

} // namespace Prism::Tuic
