/**
 * @file Dgram.hpp
 * @brief Trojan UDP 帧的流承载适配器。
 * @details 在底层流上编解码数据报帧。
 */

#pragma once
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <expected>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Contract/Io/PktXferRes.hpp>
#include <Prism/Foundation/Memory/Container.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Protocols/Trojan/AddrCodec.hpp>
#include <Prism/Protocols/Trojan/CredCodec.hpp>
#include <Prism/Protocols/Trojan/ReqCodec.hpp>
#include <Prism/Protocols/Trojan/UdpCodec.hpp>
#include <Prism/Protocols/Trojan/Types.hpp>

namespace Prism::Trojan
{

    namespace Net = boost::asio;

    /**
     * @class Dgram
     * @brief 在底层流上读写 Trojan UDP 数据报帧。
     * @tparam Memory 会话内存策略。
     * @details 持有底层承载的共享所有权。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    class Dgram : public Prism::IoCarrier
    {
    public:
        /** @brief 数据报适配器使用的会话内存策略。 */
        using MemoryType = Memory;

        /**
         * @brief 接收底层流承载。
         * @param Stream 按值接收的底层承载共享 owner。
         */
        explicit Dgram(SharedIoCarrier Stream)
            : Prism::IoCarrier(
                  [&Stream]() -> Net::any_io_executor
                  {
                      if (Stream)
                      {
                          return Stream->Executor();
                      }
                      return {};
                  }()),
              NextLayer_(std::move(Stream))
        {
        }

        /**
         * @brief 获取数据报适配器的执行器。
         * @return 有底层流时返回其执行器，否则返回基类执行器。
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
         * @brief 查询逻辑传输类型。
         * @return 返回 Udp。
         */
        [[nodiscard]] auto TransportType() const noexcept
            -> Type override
        {
            return Type::Udp;
        }

        /**
         * @brief 发送一个 UDP 数据报（WriteTo 语义）
         * @param Target 按值持有的目标地址，协程帧独立持有其值。
         * @param Payload 借用载荷；调用方须保持其存储有效且不变，直到 awaitable 完成。
         * @return 等待帧写入结束，交付载荷字节数、帧字节数和失败信息。
         * @details 同方向发送须串行。
         * @note Cancel() 请求取消；Close() 向下层转交最终关闭，成功仅表示命令已接管。
         *       释放 owner 前须等待本层及下层各自 Activity()->Drain()。
         */
        [[nodiscard]] auto AsyncSendTo(Address Target, std::span<const std::uint8_t> Payload)
            -> Net::awaitable<Prism::Contract::Io::PktXferRes>
        {
            if (!NextLayer_)
            {
                co_return Prism::Contract::Io::PktXferRes{0, 0, {Prism::Fault::Code::IoError}};
            }
            if (Payload.size() > 0xFFFF)
            {
                co_return Prism::Contract::Io::PktXferRes{0, 0, ProtocolFailure(Error::BadLength)};
            }
            BuildUdpPkt(Target, Payload, TxWire_);
            if (TxWire_.empty())
            {
                co_return Prism::Contract::Io::PktXferRes{0, 0, ProtocolFailure(Error::BadAddress)};
            }
            std::size_t Done = 0;
            while (Done < TxWire_.size())
            {
                const auto Remaining = TxWire_.size() - Done;
                const auto Part =
                    co_await WriteSome(AsBytes(std::span<const std::uint8_t>(TxWire_)).subspan(Done));
                if (Part.Bytes > Remaining)
                {
                    co_return Prism::Contract::Io::PktXferRes{
                        0,
                        Done,
                        {Prism::Fault::Code::InvalidArgument, Part.Failure.Native}};
                }
                Done += Part.Bytes;
                if (Part.Failure.Failed())
                {
                    co_return Prism::Contract::Io::PktXferRes{0, Done, Part.Failure};
                }
                if (Part.Bytes == 0)
                {
                    co_return Prism::Contract::Io::PktXferRes{0, Done,
                                                                        ProtocolFailure(Error::BrokenPipe)};
                }
            }
            co_return Prism::Contract::Io::PktXferRes{Payload.size(), Done, {}};
        }

        /**
         * @brief 接收一个 UDP 数据报（ReadFrom 语义）
         * @param[out] Source 输出源地址，须保持有效至协程结束；失败时可能已部分修改。
         * @param[out] Payload 输出载荷，须保持有效至协程结束；失败时清空。
         * @return 等待帧读取结束，交付载荷字节数、帧字节数和失败信息。
         * @note 完整数据报优先交付，同次底层终态在下次接收时粘滞返回。
         */
        [[nodiscard]] auto AsyncReceiveFrom(Address& Source, std::vector<std::uint8_t>& Payload)
            -> Net::awaitable<Prism::Contract::Io::PktXferRes>
        {
            Payload.clear();
            if (!NextLayer_)
            {
                co_return Prism::Contract::Io::PktXferRes{0, 0, {Prism::Fault::Code::IoError}};
            }
            if (PendingReadFailure_)
            {
                co_return Prism::Contract::Io::PktXferRes{0, 0, *PendingReadFailure_};
            }
            std::size_t WireBytes = 0;
            // 1. 读取地址体（ATYP + ADDR + PORT 2B BE）
            bool FrameStarted = false;
            std::array<std::uint8_t, 1> AddressTypeByte{};
            const auto AtypRead =
                co_await ReadExact(std::span<std::uint8_t>(AddressTypeByte), FrameStarted, WireBytes);
            if (AtypRead.Failed())
                co_return Prism::Contract::Io::PktXferRes{0, WireBytes, AtypRead};
            Source.Type = static_cast<AddressType>(AddressTypeByte[0]);
            std::optional<Prism::Fault::Failure> ReadFailure;
            const auto AddressError = co_await Prism::Trojan::ReadAddressBody(
                Source,
                [this, &ReadFailure, &FrameStarted,
                 &WireBytes](std::span<std::uint8_t> Buffer) -> Net::awaitable<bool>
                {
                    const auto Failure = co_await ReadExact(Buffer, FrameStarted, WireBytes);
                    if (Failure.Failed())
                        ReadFailure = Failure;
                    co_return Failure.Failed();
                });
            if (ReadFailure)
            {
                co_return Prism::Contract::Io::PktXferRes{0, WireBytes, *ReadFailure};
            }
            if (AddressError != Error::None)
            {
                co_return Prism::Contract::Io::PktXferRes{0, WireBytes,
                                                                    ProtocolFailure(AddressError)};
            }
            if (Source.Type == AddressType::Domain && Source.Host.empty())
            {
                co_return Prism::Contract::Io::PktXferRes{0, WireBytes,
                                                                    ProtocolFailure(Error::BadMessage)};
            }
            std::array<std::uint8_t, 2> Port{};
            const auto PortRead = co_await ReadExact(std::span<std::uint8_t>(Port), FrameStarted, WireBytes);
            if (PortRead.Failed())
                co_return Prism::Contract::Io::PktXferRes{0, WireBytes, PortRead};
            Source.Port = static_cast<std::uint16_t>(Port[0]) << 8 | Port[1];

            // 2. 读取头部：LEN(2 BE) + CRLF(2)
            std::array<std::uint8_t, 4> Head{};
            const auto HeadRead = co_await ReadExact(std::span<std::uint8_t>(Head), FrameStarted, WireBytes);
            if (HeadRead.Failed())
            {
                Payload.clear();
                co_return Prism::Contract::Io::PktXferRes{0, WireBytes, HeadRead};
            }
            if (Head[2] != '\r' || Head[3] != '\n')
            {
                Payload.clear();
                co_return Prism::Contract::Io::PktXferRes{0, WireBytes,
                                                                    ProtocolFailure(Error::BadMagic)};
            }
            const auto Length = static_cast<std::size_t>(Head[0]) << 8 | Head[1];

            // 3. 读取载荷
            Payload.resize(Length);
            if (Length > 0)
            {
                const auto PayloadRead = co_await ReadExact(Payload, FrameStarted, WireBytes);
                if (PayloadRead.Failed())
                {
                    Payload.clear();
                    co_return Prism::Contract::Io::PktXferRes{0, WireBytes, PayloadRead};
                }
            }
            co_return Prism::Contract::Io::PktXferRes{Payload.size(), WireBytes, {}};
        }

        /**
         * @brief 透传读取（底层流原样）
         * @param[out] Buffer 借用的输出缓冲，须保持有效至 Handler 返回。
         * @param Handler 接收读取字节数和失败；无底层时报告 IoError。
         * @note 底层存在时，非空读取优先交付本层已保存的读取终态。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (!NextLayer_)
            {
                Prism::IoCarrier::PostResult(Executor(), std::move(Handler),
                                             Prism::IoResult{0, {Prism::Fault::Code::IoError}});
                return;
            }
            if (PendingReadFailure_ && !Buffer.empty())
            {
                Prism::IoCarrier::PostResult(Executor(), std::move(Handler),
                                             Prism::IoResult{0, *PendingReadFailure_});
                return;
            }
            NextLayer_->ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 透传写入（底层流原样）
         * @param Buffer 借用的输入缓冲，须保持有效且不变至 Handler 返回。
         * @param Handler 接收写入字节数和失败；无底层时报告 IoError。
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
         * @brief 真实写半关闭转交底层流；读取方向保持可用。
         * @param Handler 接收半关闭结果；无底层时报告 IoError。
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
         * @brief 关闭底层流连接
         * @return 底层关闭请求的结果；无底层时成功。
         * @note 请求受理不表示底层活动已退休。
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
         * @brief 取消挂起操作
         * @return 底层取消请求的结果；无底层时成功。
         * @note 此操作不负责最终关闭。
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
         * @brief 获取底层传输（装饰器链导航）
         * @return 底层借用指针；无底层时为空，移交或销毁后不可依赖。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier* override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 获取底层传输（const 版本）
         * @return 底层借用指针；无底层时为空，移交或销毁后不可依赖。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier* override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 释放底层传输所有权
         * @return 移出的底层共享句柄；原来无底层时为空。
         */
        [[nodiscard]] auto Release()
            -> SharedIoCarrier override
        {
            return std::move(NextLayer_);
        }

        /**
         * @brief 获取底层流连接
         * @return 底层流的共享句柄；无底层时为空。
         */
        [[nodiscard]] auto Stream() const noexcept
            -> SharedIoCarrier
        {
            return NextLayer_;
        }

    private:
        /**
         * @brief 精确读取帧的一部分并记录读取终态。
         * @param[out] Buffer 目标缓冲，须保持有效至协程结束。
         * @param[in,out] FrameStarted 是否已读取帧字节，须保持有效至协程结束。
         * @param[in,out] FrameWireBytes 累计帧字节数，须保持有效至协程结束。
         * @return 等待读取结束，成功返回空错误，失败返回对应终态。
         */
        [[nodiscard]] auto ReadExact(std::span<std::uint8_t> Buffer, bool& FrameStarted,
                                     std::size_t& FrameWireBytes)
            -> Net::awaitable<Prism::Fault::Failure>
        {
            if (Buffer.empty())
            {
                co_return Prism::Fault::Failure{};
            }
            if (PendingReadFailure_)
            {
                auto Failure = *PendingReadFailure_;
                if (Failure.Code == Prism::Fault::Code::Eof && FrameStarted)
                {
                    Failure.Code = Prism::Fault::Code::BadMessage;
                    PendingReadFailure_ = Failure;
                }
                co_return Failure;
            }
            auto& Carrier = static_cast<Prism::IoCarrier&>(*this);
            const auto Result = co_await Carrier.ReadExact(AsBytes(Buffer));
            if (Result.Bytes > (std::numeric_limits<std::size_t>::max)() - FrameWireBytes)
            {
                FrameWireBytes = (std::numeric_limits<std::size_t>::max)();
            }
            else
            {
                FrameWireBytes += Result.Bytes;
            }
            FrameStarted = FrameStarted || Result.Bytes != 0U;
            if (Result.Failure.Failed())
            {
                if (Result.Bytes == Buffer.size())
                {
                    PendingReadFailure_ = Result.Failure;
                    co_return Prism::Fault::Failure{};
                }
                auto Failure = Result.Failure;
                if (Failure.Code == Prism::Fault::Code::Eof && FrameStarted)
                {
                    Failure.Code = Prism::Fault::Code::BadMessage;
                }
                PendingReadFailure_ = Failure;
                co_return Failure;
            }
            if (Result.Bytes != Buffer.size())
            {
                co_return Prism::Fault::Failure{Prism::Fault::Code::BadMessage, Result.Failure.Native};
            }
            co_return Prism::Fault::Failure{};
        }

        /**
         * @brief 将 Trojan 协议错误映射为统一失败。
         * @param Value 待映射的协议错误。
         * @return 映射后的失败状态。
         */
        [[nodiscard]] static auto ProtocolFailure(Error Value) noexcept
            -> Prism::Fault::Failure
        {
            return {Prism::Fault::ToCode(Prism::make_error_code(Value))};
        }

        /** @brief 底层流连接的共享 owner。 */
        SharedIoCarrier NextLayer_;
        /** @brief 下一次读取需要交付的粘滞终态。 */
        std::optional<Prism::Fault::Failure> PendingReadFailure_;
        /** @brief 使用 Arena 的会话内存策略。 */
        Memory Mem_;
        /** @brief 使用会话 Arena 复用的发送帧缓冲。 */
        typename Memory::template Buffer<std::uint8_t> TxWire_{
            Mem_.Arena()};
    };

    /** @brief 使用默认内存策略的共享数据报适配器。 */
    using SharedDgram = std::shared_ptr<Dgram<>>;

} // namespace Prism::Trojan
