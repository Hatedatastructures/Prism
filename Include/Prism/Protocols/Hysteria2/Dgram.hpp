/**
 * @file Dgram.hpp
 * @brief Hysteria2 QUIC 数据报的编解码、分片及重组。
 */

#pragma once
#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Memory/Container.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Common/IoBridge.hpp>
#include <Prism/Protocols/Hysteria2/Datagram/Fragments.hpp>
#include <Prism/Protocols/Hysteria2/Io.hpp>
#include <Prism/Protocols/Hysteria2/Types.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/ip/address_v6.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/container/small_vector.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace Prism::Hysteria2
{

    /** @brief 常见 UDP 数据报内联到协议 owner 中，超出 2 KiB 时回退堆存储。 */
    using DatagramPayload = boost::container::small_vector<std::uint8_t, 2048>;

    /**
     * @brief 基于数据报载体编解码、分片和重组 Hysteria2 UDP。
     * @tparam Memory 发送缓冲使用的会话内存策略。
     * @details 与调用方共享底层载体所有权。
     * @note QUIC 提供者须先接入数据报载体。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    class Dgram : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 接管已就绪的数据报载体。
         * @param Upstream 已就绪的底层数据报传输，按值接收共享所有权。
         */
        explicit Dgram(SharedIoCarrier Upstream)
            : Prism::IoCarrier(Detail::InitialExecutor(Upstream)),
              NextLayer_(std::move(Upstream))
        {
        }

        /**
         * @brief 获取当前执行器。
         * @return 底层存在时返回其执行器，否则返回构造时保存的基类执行器。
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
         * @brief 查询传输类型。
         * @return 始终返回 Udp。
         */
        [[nodiscard]] auto TransportType() const noexcept
            -> Type override
        {
            return Type::Udp;
        }

        /**
         * @brief 发送一个 UDP 数据报（WriteTo 语义）
         * @param Destination 帧内目标地址，须保持有效且不变至等待结束。
         * @param Payload 载荷，须保持有效且不变至等待结束。
         * @param SessionId 本次数据报的关联 ID，回复必须使用接收时取得的 ID。
         * @return 等待发送结束；成功返回无失败值，底层失败保留可用的原生原因。
         * @note 操作切换至载体执行器；同一对象的发送操作不得重叠。
         *       标准格式分片发送失败前，部分分片可能已经发出。
         *       调用方须持有本对象至协程完成。
         */
        [[nodiscard]] auto AsyncSendTo(const Address& Destination, std::span<const std::uint8_t> Payload,
            std::uint32_t SessionId)
            -> Net::awaitable<Prism::Fault::Failure>
        {
            co_await DispatchToExecutor();
            if (!NextLayer_)
            {
                co_return Prism::Fault::FromNative(make_error_code(Error::NotOpen));
            }
            if (NextLayer_->TransportType() != Prism::IoCarrier::Type::Udp)
            {
                co_return Prism::Fault::FromNative(make_error_code(Error::Unsupported));
            }
            if (Destination.Host.empty() ||
                (Destination.Type != AddressType::Ipv4 && Destination.Type != AddressType::Ipv6 &&
                    Destination.Type != AddressType::Domain))
            {
                co_return Prism::Fault::FromNative(make_error_code(Error::BadAddress));
            }
            const auto DestinationText = AddressText(Destination);
            if (DestinationText.empty() || DestinationText.size() > 2048U)
                co_return Prism::Fault::FromNative(make_error_code(Error::BadAddress));
            if (!ParseEndpoint(DestinationText, nullptr))
            {
                co_return Prism::Fault::FromNative(make_error_code(Error::BadAddress));
            }
            if (Payload.size() > Detail::MaxUdpPayloadSize)
            {
                co_return Prism::Fault::FromNative(make_error_code(Error::BadLength));
            }
            const auto Maximum = Detail::MaxReferenceUdpFragmentPayload(DestinationText.size());
            if (!Maximum)
                co_return Prism::Fault::FromNative(make_error_code(Error::BadLength));
            std::size_t FragmentCount{1U};
            if (!Payload.empty())
            {
                FragmentCount = (Payload.size() + *Maximum - 1U) / *Maximum;
            }
            if (FragmentCount == 0U || FragmentCount > 255U)
                co_return Prism::Fault::FromNative(make_error_code(Error::BadLength));
            const auto Packet = static_cast<std::uint16_t>(PacketId_++);
            for (std::size_t Index = 0; Index < FragmentCount; ++Index)
            {
                const auto Offset = Index * *Maximum;
                const auto Count = (std::min)(*Maximum, Payload.size() - Offset);
                const Detail::ReferenceUdpBuildInput Input{SessionId, Packet,
                    static_cast<std::uint8_t>(Index), static_cast<std::uint8_t>(FragmentCount),
                    DestinationText, Payload.subspan(Offset, Count)};
                if (!Detail::BuildReferenceUdpFragment(Input, TxWire_))
                    co_return Prism::Fault::FromNative(make_error_code(Error::BadLength));
                const auto Sent = co_await SendWire();
                if (Sent.Failed())
                    co_return Sent;
            }
            co_return Prism::Fault::Failure{};
        }

        /**
         * @brief 接收一个 UDP 数据报（ReadFrom 语义）
         * @param[out] Source 输出帧内地址，须保持有效至协程完成；解析失败时类型可能已改变。
         * @param[out] Payload 输出载荷，须保持有效至协程完成。
         * @param[out] SessionId 输出数据报的关联 ID，须保持有效至协程完成。
         * @return 等待接收和解析；完整有效载荷先返回 None，失败返回错误，同次终态保留给后续接收。
         * @note 同一对象的接收操作不得重叠。标准格式分片未完整重组且出现终态时立即返回。
         *       调用方须持有本对象至协程完成。
         */
        [[nodiscard]] auto AsyncReceiveFrom(Address& Source, DatagramPayload& Payload,
            std::uint32_t& SessionId)
            -> Net::awaitable<Error>
        {
            return ReceiveFrom(Source, Payload, SessionId);
        }

        /**
         * @brief 查询接收端保存的底层终态，仅在接收执行器读取。
         * @return 已保存时返回失败值及可用的原生原因，否则返回空值。
         * @details 完整帧先于同次终态交付。
         */
        [[nodiscard]] auto ReceiveTerminal() const noexcept
            -> std::optional<Prism::Fault::Failure>
        {
            return PendingReceiveTerminal_;
        }

    private:
        /**
         * @brief 接收并解析一个完整数据报。
         * @param[out] Source 帧内来源地址，须保持有效至等待结束；解析失败时类型可能已改变。
         * @param[out] Payload 接收载荷，须保持有效至等待结束。
         * @param[out] SessionId 接收关联 ID，须保持有效至等待结束。
         * @return 等待接收结束；成功返回 None，否则返回解析或底层读取对应的错误。
         * @note 调用方须持有本对象至协程完成。
         */
        [[nodiscard]] auto ReceiveFrom(Address& Source, DatagramPayload& Payload, std::uint32_t& SessionId)
            -> Net::awaitable<Error>
        {
            co_await DispatchToExecutor();
            if (PendingReceiveTerminal_)
            {
                co_return Detail::ReadFailureToError(*PendingReceiveTerminal_);
            }
            if (!NextLayer_)
            {
                co_return Error::NotOpen;
            }
            if (NextLayer_->TransportType() != Prism::IoCarrier::Type::Udp)
            {
                co_return Error::Unsupported;
            }
            while (true)
            {
                std::array<std::uint8_t, Detail::MaxDatagramFrameSize + 1U> Datagram;
                const auto Part = co_await ReadWire(AsBytes(std::span<std::uint8_t>(Datagram)));
                const auto N = Part.Bytes;
                const auto HasTerminal = Part.Failure.Failed();
                auto TerminalError = Error::UnexpectedEof;
                if (HasTerminal)
                {
                    TerminalError = Detail::ReadFailureToError(Part.Failure);
                }
                if (HasTerminal)
                {
                    PendingReceiveTerminal_ = Part.Failure;
                }
                if (HasTerminal && N > Datagram.size())
                    co_return TerminalError;
                if (N > Datagram.size())
                    co_return Error::BadLength;
                if (N == 0)
                    co_return TerminalError;
                const auto Data = std::span<const std::uint8_t>(Datagram.data(), N);
                const auto Fragment = Detail::ParseReferenceUdpFragment(Data);
                if (!Fragment)
                {
                    co_return Fragment.error();
                }
                if (Fragment->FragmentCount == 1U)
                {
                    if (!Reassembler_.HasPending())
                    {
                        if (!ParseEndpoint(Fragment->Address, &Source))
                            co_return Error::BadAddress;
                        SessionId = Fragment->SessionId;
                        Payload.assign(Fragment->Payload.begin(), Fragment->Payload.end());
                        co_return Error::None;
                    }
                }
                auto Packet = Reassembler_.Accept(*Fragment);
                if (!Packet)
                    co_return Packet.error();
                if (!Packet->has_value())
                {
                    if (HasTerminal)
                        co_return TerminalError;
                    continue;
                }
                auto Complete = std::move(**Packet);
                if (!ParseEndpoint(Complete.Address, &Source))
                    co_return Error::BadAddress;
                SessionId = Complete.SessionId;
                Payload.assign(Complete.Payload.begin(), Complete.Payload.end());
                co_return Error::None;
            }
        }

    public:
        /**
         * @brief 透传读取底层数据报。
         * @param Buffer 接收缓冲，须保持有效至完成处理返回。
         * @param Handler 接收字节数和失败结果的处理器。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::Protocols::StartPartialRead(
                Prism::Protocols::PartialReadInput<Dgram>{Owner(), Buffer, Executor()}, std::move(Handler));
        }

        /**
         * @brief 透传写入底层数据报。
         * @param Buffer 待写缓冲，须保持有效且不变至完成处理返回。
         * @param Handler 接收字节数和失败结果的处理器。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::Protocols::StartPartialWrite(
                Prism::Protocols::PartialWriteInput<Dgram>{Owner(), Buffer, Executor()}, std::move(Handler));
        }

        /**
         * @brief 将写半关闭请求交给底层数据报载体。
         * @param Handler 接收底层结果；载体缺失时接收 NotOpen。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (!NextLayer_)
            {
                Prism::IoCarrier::PostResult(Executor(), std::move(Handler),
                    Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))});
                return;
            }
            NextLayer_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 请求关闭底层载体。
         * @return 底层缺失或关闭请求成功时返回空结果，否则返回底层错误。
         * @note 实际排空须另行等待相关活动。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            if (!NextLayer_)
            {
                return {};
            }
            return NextLayer_->Close();
        }

        /**
         * @brief 请求取消底层挂起操作。
         * @return 底层缺失或取消请求成功时返回空结果，否则返回底层错误。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            if (!NextLayer_)
            {
                return {};
            }
            return NextLayer_->Cancel();
        }

        /** @brief 一次部分读写的借用参数；只在本类与前门之间传递。 */
        struct PartialArgs final
        {
            /** @brief 为 true 时使用写缓冲，否则使用读缓冲。 */
            bool IsWrite{false};
            /** @brief 借用的读取缓冲。 */
            std::span<std::byte> Read;
            /** @brief 借用的写入缓冲。 */
            std::span<const std::byte> Write;
        };

        /**
         * @brief 数据面部分读实现，由正式前门复用。
         * @param[out] Buffer 接收缓冲，须保持有效至协程结束。
         * @return 等待读取结束，返回底层字节数和失败结果。
         * @note 调用方须持有本对象至协程结束。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            return Partial(PartialArgs{false, Buffer, {}});
        }

        /**
         * @brief 数据面部分写实现，由正式前门复用；保留底层短写事实。
         * @param Buffer 待写缓冲，须保持有效且不变至协程结束。
         * @return 等待写入结束，返回底层字节数和失败结果。
         * @note 调用方须持有本对象至协程结束。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            return Partial(PartialArgs{true, {}, Buffer});
        }

        /**
         * @brief 数据面部分读写实现；原样保留底层字节数与失败结果。
         * @param Args 借用的读写参数；所用缓冲须保持有效至协程结束，写缓冲还须保持不变。
         * @return 等待读写结束，返回底层字节数和失败结果。
         * @note 调用方须持有本对象至协程结束。
         */
        [[nodiscard]] auto Partial(PartialArgs Args)
            -> Net::awaitable<Prism::IoResult>
        {
            co_await DispatchToExecutor();
            if (!NextLayer_)
            {
                co_return Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))};
            }
            if (Args.IsWrite)
            {
                co_return co_await NextLayer_->WriteSome(Args.Write);
            }
            co_return co_await NextLayer_->ReadSome(Args.Read);
        }

        /**
         * @brief 借用底层传输。
         * @return 底层指针；为空时返回空指针，Release 或销毁可能使其失效。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier* override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 借用只读的底层传输。
         * @return 底层指针；为空时返回空指针，Release 或销毁可能使其失效。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier* override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 移出本对象持有的底层传输共享句柄。
         * @return 原底层传输；其他共享持有者仍可保留它。
         */
        [[nodiscard]] auto Release()
            -> SharedIoCarrier override
        {
            return std::move(NextLayer_);
        }

        /**
         * @brief 获取底层传输的共享句柄。
         * @return 底层句柄；没有底层传输时为空。
         */
        [[nodiscard]] auto Stream() const noexcept
            -> SharedIoCarrier
        {
            return NextLayer_;
        }

    private:
        /**
         * @brief 获取本数据报连接的共享指针，供异步操作保活。
         * @return 当前连接的共享句柄。
         */
        [[nodiscard]] auto Owner()
            -> std::shared_ptr<Dgram>
        {
            return std::static_pointer_cast<Dgram>(IoCarrier::shared_from_this());
        }

        /**
         * @brief 在底层存在时切换到其执行器。
         * @return 等待调度完成；底层缺失时直接结束。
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
         * @brief 将地址和端口格式化为文本。
         * @param AddressValue 待格式化的地址。
         * @return IPv6 使用方括号，其他类型直接附加端口。
         */
        [[nodiscard]] static auto AddressText(const Address& AddressValue)
            -> std::string;

        /**
         * @brief 发送当前编码缓冲并检查完整写入。
         * @return 等待写入结束；成功返回无失败值，否则返回底层、长度或短写错误。
         */
        [[nodiscard]] auto SendWire()
            -> Net::awaitable<Prism::Fault::Failure>
        {
            const auto Part = co_await WriteWire(AsBytes(std::span<const std::uint8_t>(TxWire_)));
            if (Part.Failure.Failed())
                co_return Part.Failure;
            if (Part.Bytes > TxWire_.size())
                co_return Prism::Fault::FromNative(make_error_code(Error::BadLength));
            if (Part.Bytes != TxWire_.size())
                co_return Prism::Fault::FromNative(make_error_code(Error::IoError));
            co_return Prism::Fault::Failure{};
        }

        /**
         * @brief 从底层读取数据报。
         * @param[out] Buffer 接收缓冲，须保持有效至等待结束。
         * @return 等待读取结束，返回底层字节数和失败结果。
         */
        [[nodiscard]] auto ReadWire(const std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            co_return co_await NextLayer_->ReadSome(Buffer);
        }

        /**
         * @brief 向底层写入数据报。
         * @param Buffer 待写缓冲，须保持有效且不变至等待结束。
         * @return 等待写入结束，返回底层字节数和失败结果。
         */
        [[nodiscard]] auto WriteWire(const std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            co_return co_await NextLayer_->WriteSome(Buffer);
        }

        /**
         * @brief 校验地址和端口文本并按需写入结果。
         * @param Text 待解析的端点文本。
         * @param[out] Output 非空时接收地址；失败时类型可能已改变。
         * @return 解析成功返回 true，否则返回 false。
         */
        [[nodiscard]] static auto ParseEndpoint(std::string_view Text, Address* Output)
            -> bool;

        /** @brief 共享持有的底层数据报传输。 */
        SharedIoCarrier NextLayer_;
        /** @brief 接收时保存并持续交付的底层终态。 */
        std::optional<Prism::Fault::Failure> PendingReceiveTerminal_{};
        /** @brief 发送时递增的数据报包标识。 */
        std::uint32_t PacketId_{0};
        /** @brief 管理发送缓冲资源的会话内存策略。 */
        Memory Mem_;
        /** @brief 使用会话内存资源复用的发送缓冲。 */
        typename Memory::template Buffer<std::uint8_t> TxWire_{
            Mem_.Arena()};
        /** @brief 接收侧的标准格式分片重组状态。 */
        Detail::ReferenceUdpFragmentReassembler Reassembler_;
    };

    /// 包连接共享指针
    using SharedDgram = std::shared_ptr<Dgram<>>;

    static_assert(Prism::IoCarrierLike<Dgram<>>);

} // namespace Prism::Hysteria2

#include <Prism/Protocols/Hysteria2/DgramAddr.hpp>
