/**
 * @file Dgram.hpp
 * @brief Tuic UDP 包连接对象（Transmission 装饰器）
 * @details UDP 数据面连接：将底层数据报传输（Unreliable，
 * 或任意包边界的传输）包装为 Tuic packet 帧编解码层。
 * TUIC packet 携带 association、packet ID、分片信息、地址和载荷。
 * association 由调用方随每个包显式提供；packet ID 由本对象维护。
 * @note 继承 Prism::Transmission，构造函数传入底层传输（相当于
 * socket 收发的持有者），对齐 Conn 的装饰器链模式。
 */

#pragma once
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
#include <utility>
#include <vector>

#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Memory/Container.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Transport/Transmission.hpp>
#include <Prism/Protocols/Tuic/Datagram/Packets.hpp>
#include <Prism/Protocols/Tuic/DgramPacketReceiver.hpp>
#include <Prism/Protocols/Tuic/Codec.hpp>
#include <Prism/Protocols/Tuic/Types.hpp>
#include <tuple>

namespace Prism::Tuic
{
    /**
     * @class Dgram
     * @brief Tuic UDP 包连接对象（Transmission 装饰器）
     * @details 持有底层数据报传输的独占所有权，对外暴露包级 API
     * （AsyncSendTo / AsyncReceiveFrom），内部完成 packet 帧
     * 编解码（Codec.hpp 纯函数）。由工厂（ConnectPacket /
     * AcceptPacket）创建。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    class Dgram : public Prism::Transmission
    {
    public:
        /**
         * @brief 构造函数（工厂调用）
         * @param Upstream 底层数据报或已认证 QUIC 数据流（所有权移交）
         */
        explicit Dgram(SharedTransmission Upstream)
            : Prism::Transmission(Upstream ? Upstream->Executor() : Net::any_io_executor{}),
              NextLayer_(std::move(Upstream))
        {
        }

        /**
         * @brief 获取执行器（委托底层传输）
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
         * @brief 传输类型（数据报）
         */
        [[nodiscard]] auto TransportType() const noexcept -> Type override
        {
            return Type::Udp;
        }

        /**
         * @brief 发送一个 UDP 数据报（WriteTo 语义）
         * @param Request 按值转移的 association、帧内地址和载荷。
         * @return 正式失败值；保留底层取消与原生错误的 category/value。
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
            std::pmr::monotonic_buffer_resource AddressResource(
                AddressStorage.data(), AddressStorage.size(), std::pmr::new_delete_resource());
            typename Memory::template Buffer<std::uint8_t> AddressWire{&AddressResource};
            AddressWire.reserve(AddressStorage.size());
            std::array<std::uint8_t, Detail::MaxDatagramFrameSize> WireStorage;
            std::pmr::monotonic_buffer_resource WireResource(
                WireStorage.data(), WireStorage.size(), std::pmr::new_delete_resource());
            typename Memory::template Buffer<std::uint8_t> Wire{&WireResource};
            const bool DatagramTransport = Transport->TransportType() == Prism::Transmission::Type::Udp;
            const auto Plan = Detail::BuildDatagramPlan(Detail::DatagramBuildRequest{
                Request.AssocId, PacketId_, Request.Destination, Request.Payload.size(), DatagramTransport},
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
                const auto Capacity = Index == 0U ? Plan->FirstPayloadSize : Plan->LaterPayloadSize;
                const auto Count = (std::min)(Capacity, Request.Payload.size() - Offset);
                MessageValue.FragId = static_cast<std::uint8_t>(Index);
                MessageValue.Size = static_cast<std::uint16_t>(Count);
                Detail::BuildIntoImpl({MessageValue,
                    std::span<const std::uint8_t>(Request.Payload).subspan(Offset, Count),
                    std::span<const std::uint8_t>(AddressWire)}, Wire);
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
         * @brief 接收一个 UDP 数据报（ReadFrom 语义）
         * @param Output 调用方借出至操作完成的拥有型结果；失败时不修改。
         * @return 正式失败值；完整包先于同读终态交付，并保留原生错误身份。
         * @note 调用方须持有本对象与 Output 直到完成，并从串行 executor/strand
         * 驱动接收。取消和最终关闭由连接 owner 负责；本操作不执行半关闭。
         */
        [[nodiscard]] auto AsyncReceiveFrom(ReceivedDatagram &Output)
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
                if (NextLayer_ &&
                    NextLayer_->TransportType() == Prism::Transmission::Type::Udp)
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
            Detail::DgramPacketReceiver Receiver(Transport, DatagramBuffer);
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
                        if (Transport->TransportType() == Prism::Transmission::Type::Udp)
                            PendingReceiveTerminal_.reset();
                        co_return Failure;
                    }
                    continue;
                }

                auto Complete = Reassembler_.Accept(
                    std::move(*Received.Value));
                if (!Complete)
                {
                    co_return Detail::DatagramProtocolFailure(Complete.error());
                }
                if (!Complete->has_value())
                {
                    if (PendingReceiveTerminal_)
                    {
                        const auto Failure = *PendingReceiveTerminal_;
                        if (Transport->TransportType() ==
                            Prism::Transmission::Type::Udp)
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
         * @brief 透传读取（底层数据报原样）
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler) -> void override
        {
            Initiate<DgramReadWork>(DgramRead{std::static_pointer_cast<Dgram>(Transmission::shared_from_this()), Buffer}, std::move(Handler));
        }

        /**
         * @brief 透传写入（底层数据报原样）
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void override
        {
            Initiate<DgramWriteWork>(DgramWrite{std::static_pointer_cast<Dgram>(Transmission::shared_from_this()), Buffer}, std::move(Handler));
        }

        /** @brief 真实写半关闭转交底层数据报载体；读取方向保持可用。 */
        auto StartWriteShutdown(Completion Handler) -> void override
        {
            if (!NextLayer_)
            {
                Prism::Transmission::PostResult(Executor(), std::move(Handler), Prism::IoResult{0, {Prism::Fault::Code::IoError}});
                return;
            }
            NextLayer_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 关闭底层传输
         */
        [[nodiscard]] auto OnClose() -> ControlResult override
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
         * @brief 取消挂起操作
         */
        [[nodiscard]] auto OnCancel() -> ControlResult override
        {
            if (NextLayer_)
            {
                return NextLayer_->Cancel();
            }
            return {};
        }

        /**
         * @brief 获取底层传输（装饰器链导航）
         */
        [[nodiscard]] auto NextLayer() noexcept -> Prism::Transmission * override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 获取底层传输（const 版本）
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
         * @brief 获取底层传输共享引用
         * @return 底层传输共享指针
         */
        [[nodiscard]] auto Stream() const noexcept -> SharedTransmission
        {
            return NextLayer_;
        }

    private:
        struct DgramRead final { std::shared_ptr<Dgram> Owner; std::span<std::byte> Buffer; };
        struct DgramWrite final { std::shared_ptr<Dgram> Owner; std::span<const std::byte> Buffer; };
        struct DgramReadWork final
        {
            template<class State>
            auto operator()(State Operation, DgramRead Input) const -> void
            {
                Prism::Transmission::ConfigureIo(Operation);
                if (!Input.Owner) co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                co_return std::tuple{co_await Net::co_spawn(
                    Input.Owner->Executor(), Input.Owner->ReadPartial(Input.Buffer), Net::deferred)};
            }
        };
        struct DgramWriteWork final
        {
            template<class State>
            auto operator()(State Operation, DgramWrite Input) const -> void
            {
                Prism::Transmission::ConfigureIo(Operation);
                if (!Input.Owner) co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                co_return std::tuple{co_await Net::co_spawn(
                    Input.Owner->Executor(), Input.Owner->WritePartial(Input.Buffer), Net::deferred)};
            }
        };
        template<class Work, class Input>
        auto Initiate(Input Value, Completion Handler) -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()), Handler, std::move(Value));
        }

        /** @brief 切到连接 executor 后透传真实部分读；上游已释放返回确定失败码。 */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult>
        {
            co_await DispatchToExecutor();
            if (!NextLayer_)
            {
                co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
            }
            co_return co_await NextLayer_->ReadSome(Buffer);
        }

        /** @brief 切到连接 executor 后透传真实部分写；上游已释放返回确定失败码。 */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer) -> Net::awaitable<Prism::IoResult>
        {
            co_await DispatchToExecutor();
            if (!NextLayer_)
            {
                co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
            }
            co_return co_await NextLayer_->WriteSome(Buffer);
        }

        [[nodiscard]] auto DispatchToExecutor() -> Net::awaitable<void>
        {
            if (NextLayer_)
            {
                co_await Net::dispatch(NextLayer_->Executor(), Net::use_awaitable);
            }
        }

        /** @brief 首次接收时分配连接级缓冲，并跨 packet 复用至 owner 销毁。 */
        [[nodiscard]] auto ReceiveDatagramBuffer() noexcept -> std::span<std::uint8_t>
        {
            try
            {
                if (!ReceiveDatagramBuffer_)
                {
                    ReceiveDatagramBuffer_ =
                        std::make_unique<std::array<std::uint8_t, 65536>>();
                }
                return std::span<std::uint8_t>(*ReceiveDatagramBuffer_);
            }
            catch (...)
            {
                return {};
            }
        }

        SharedTransmission NextLayer_; ///< 底层数据报传输（独占所有权）
        std::unique_ptr<std::array<std::uint8_t, 65536>> ReceiveDatagramBuffer_{};
        std::uint16_t PacketId_{0};     ///< 下一个 UDP 包 ID（从 0 开始）
        Detail::DatagramReassembler Reassembler_; ///< TUIC packet 分片重组器
        std::optional<Prism::Fault::Failure> PendingReceiveTerminal_{}; ///< TCP 流终态持续保留；UDP 错误延迟交付一次。
        std::atomic<bool> CloseDelivered_{false}; ///< 本层最终关闭命令已交付，后续数据报操作按关闭错误返回。
    };

    /// 包连接共享指针
    using SharedDgram = std::shared_ptr<Dgram<>>;

    static_assert(Prism::TransmissionLike<Dgram<>>);

} // namespace Prism::Tuic
