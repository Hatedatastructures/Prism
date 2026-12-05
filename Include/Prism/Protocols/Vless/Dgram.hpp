/**
 * @file Dgram.hpp
 * @brief VLESS 普通 UDP 长度帧连接。
 * @details 帧包含大端长度和载荷，不携带逐包地址。
 */
#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <memory>
#include <span>
#include <utility>
#include <vector>

#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Memory/Container.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Contract/Io/PktXferRes.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Protocols/Vless/Types.hpp>
#include <Prism/Protocols/Vless/UdpCodec.hpp>

namespace Prism::Vless
{
    namespace Net = boost::asio;

    /**
     * @brief VLESS UDP 包连接；其目标仅由建立此连接的握手确定。
     * @tparam Memory 调用方提供的会话内存资源策略。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    class Dgram : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 保存已完成普通 UDP 握手的流连接。
         * @param Stream 共享持有的底层载体。
         */
        explicit Dgram(SharedIoCarrier Stream)
            : Prism::IoCarrier([&]() -> Net::any_io_executor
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
         * @brief 获取执行器。
         * @return 底层执行器；没有底层传输时返回基类执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            if (NextLayer_)
            {
                return NextLayer_->Executor();
            }
            return Prism::IoCarrier::Executor();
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
         * @brief 编码并写出一条数据报长度帧。
         * @param Payload 借用的载荷，须保持有效且不变至协程结束。
         * @return 等待发送结束，返回载荷和 wire 进度及失败。
         * @note 调用方须保持本对象有效，并串行使用同方向操作。
         */
        [[nodiscard]] auto AsyncSendDatagram(
            const std::span<const std::uint8_t> Payload)
            -> Net::awaitable<Prism::Contract::Io::PktXferRes>
        {
            if (!NextLayer_)
            {
                co_return Prism::Contract::Io::PktXferRes{
                    0, 0, {Prism::Fault::Code::IoError}};
            }
            const auto Encoded = BuildUdpPkt(Payload, TxWire_);
            if (!Encoded)
            {
                co_return Prism::Contract::Io::PktXferRes{
                    0, Encoded.error().Transferred, Encoded.error().Cause};
            }

            std::size_t Written = 0;
            while (Written < TxWire_.size())
            {
                const auto Remaining = TxWire_.size() - Written;
                const auto Part = co_await NextLayer_->WriteSome(
                    AsBytes(std::span<const std::uint8_t>(TxWire_).subspan(Written)));
                if (Part.Bytes > Remaining)
                {
                    const auto Progress = [&]() -> std::size_t
                    {
                        if (Part.Bytes > (std::numeric_limits<std::size_t>::max)() - Written)
                        {
                            return (std::numeric_limits<std::size_t>::max)();
                        }
                        return Written + Part.Bytes;
                    }();
                    co_return Prism::Contract::Io::PktXferRes{
                        0, Progress,
                        {Prism::Fault::Code::InvalidArgument, Part.Failure.Native}};
                }
                Written += Part.Bytes;
                if (Part.Failure.Failed())
                {
                    co_return Prism::Contract::Io::PktXferRes{
                        0, Written, Part.Failure};
                }
                if (Part.Bytes == 0U)
                {
                    co_return Prism::Contract::Io::PktXferRes{
                        0, Written, {Prism::Fault::Code::WouldBlock}};
                }
            }
            co_return Prism::Contract::Io::PktXferRes{
                Payload.size(), Written, {}};
        }

        /**
         * @brief 读取一条数据报长度帧。
         * @param[out] Payload 借用的输出缓冲，须保持有效至协程结束。
         * @return 等待接收结束，返回载荷和 wire 进度及失败。
         * @note 失败时不更新输出；调用方须保活本对象并串行接收。
         */
        [[nodiscard]] auto AsyncReceiveDatagram(
            std::vector<std::uint8_t> &Payload)
            -> Net::awaitable<Prism::Contract::Io::PktXferRes>
        {
            if (!NextLayer_)
            {
                co_return Prism::Contract::Io::PktXferRes{
                    0, 0, {Prism::Fault::Code::IoError}};
            }

            std::array<std::uint8_t, 2> Length{};
            const auto Header = co_await ReadExact(std::span<std::uint8_t>(Length));
            if (!Header)
            {
                auto Failure = Header.error();
                if (Failure.Cause.Code == Prism::Fault::Code::Eof &&
                    Failure.Transferred > 0U)
                {
                    Failure.Cause.Code = Prism::Fault::Code::BadMessage;
                }
                co_return Prism::Contract::Io::PktXferRes{
                    0, Failure.Transferred, std::move(Failure.Cause)};
            }

            const auto Size = (static_cast<std::size_t>(Length[0]) << 8U) | Length[1];
            RxWire_.clear();
            RxWire_.reserve(Size + Length.size());
            RxWire_.insert(RxWire_.end(), Length.begin(), Length.end());
            RxWire_.resize(Size + Length.size());
            if (Size != 0U)
            {
                const auto Body = co_await ReadExact(
                    std::span<std::uint8_t>(RxWire_).subspan(Length.size()));
                if (!Body)
                {
                    auto Failure = Body.error();
                    if (Failure.Cause.Code == Prism::Fault::Code::Eof)
                        Failure.Cause.Code = Prism::Fault::Code::BadMessage;
                    co_return Prism::Contract::Io::PktXferRes{
                        0, Length.size() + Failure.Transferred,
                        std::move(Failure.Cause)};
                }
            }

            std::span<const std::uint8_t> View;
            const auto Parsed = ParseUdpPkt(
                std::span<const std::uint8_t>(RxWire_.data(), RxWire_.size()), View);
            if (!Parsed)
            {
                co_return Prism::Contract::Io::PktXferRes{
                    0, RxWire_.size(), Parsed.error().Cause};
            }
            Payload.assign(View.begin(), View.end());
            co_return Prism::Contract::Io::PktXferRes{
                Payload.size(), RxWire_.size(), {}};
        }

        /**
         * @brief 向底层载体转交部分读取。
         * @param Buffer 借用的输出缓冲，须保持有效至回调返回。
         * @param Handler 接收字节数和读取结果。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (!NextLayer_)
            {
                Prism::IoCarrier::PostResult(
                    Executor(), std::move(Handler),
                    Prism::IoResult{0, {Prism::Fault::Code::IoError}});
                return;
            }
            NextLayer_->ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 向底层载体转交部分写入。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至回调返回。
         * @param Handler 接收字节数和写入结果。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (!NextLayer_)
            {
                Prism::IoCarrier::PostResult(
                    Executor(), std::move(Handler),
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
                Prism::IoCarrier::PostResult(
                    Executor(), std::move(Handler),
                    Prism::IoResult{0, {Prism::Fault::Code::IoError}});
                return;
            }
            NextLayer_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 请求关闭底层载体。
         * @return 底层关闭结果；没有载体时返回成功。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            if (NextLayer_)
            {
                return NextLayer_->Close();
            }
            return ControlResult{};
        }

        /**
         * @brief 请求取消底层操作。
         * @return 底层取消结果；没有载体时返回成功。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            if (NextLayer_)
            {
                return NextLayer_->Cancel();
            }
            return ControlResult{};
        }

        /**
         * @brief 借用底层载体。
         * @return 底层指针；没有载体时为空，移出载体或销毁连接后不得继续借用。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier * override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 借用只读底层载体。
         * @return 底层指针；没有载体时为空，移出载体或销毁连接后不得继续借用。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier * override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 移出底层载体句柄。
         * @return 原共享句柄；没有载体时为空。
         */
        [[nodiscard]] auto Release()
            -> SharedIoCarrier override
        {
            return std::move(NextLayer_);
        }

        /**
         * @brief 获取底层载体。
         * @return 共享句柄；没有载体时为空。
         */
        [[nodiscard]] auto Stream() const noexcept
            -> SharedIoCarrier
        {
            return NextLayer_;
        }

    private:
        /**
         * @brief 从底层载体精确读取字段。
         * @param Buffer 借用的输出缓冲，须保持有效至协程结束。
         * @return 等待读取结束；成功无值，失败返回原因和已读字节数。
         * @note 同次读取包含终态时，即使字节已读满也返回该失败。
         */
        [[nodiscard]] auto ReadExact(const std::span<std::uint8_t> Buffer)
            -> Net::awaitable<UdpResult>
        {
            std::size_t Read = 0;
            while (Read < Buffer.size())
            {
                if (!NextLayer_)
                {
                    co_return std::unexpected(UdpFailure{
                        {Prism::Fault::Code::IoError}, Read});
                }
                const auto Part = co_await NextLayer_->ReadSome(
                    AsBytes(Buffer.subspan(Read)));
                const auto Remaining = Buffer.size() - Read;
                if (Part.Bytes > Remaining)
                {
                    co_return std::unexpected(UdpFailure{
                        {Prism::Fault::Code::InvalidArgument, Part.Failure.Native}, Read});
                }
                Read += Part.Bytes;
                if (Part.Failure.Failed())
                {
                    co_return std::unexpected(UdpFailure{Part.Failure, Read});
                }
                if (Part.Bytes == 0U)
                {
                    if (Read == 0U)
                    {
                        co_return std::unexpected(UdpFailure{{Prism::Fault::Code::Eof}, Read});
                    }
                    co_return std::unexpected(UdpFailure{{Prism::Fault::Code::BadMessage}, Read});
                }
            }
            co_return UdpResult{};
        }

        /** @brief 共享持有的底层载体。 */
        SharedIoCarrier NextLayer_;
        /** @brief 连接内存策略。 */
        Memory Mem_;
        /** @brief 发送帧编码缓冲，由同方向操作串行使用。 */
        typename Memory::template Buffer<std::uint8_t> TxWire_{Mem_.Arena()};
        /** @brief 接收帧缓冲，由同方向操作串行使用。 */
        typename Memory::template Buffer<std::uint8_t> RxWire_{Mem_.Arena()};
    };

    /** @brief 默认内存策略的数据报连接共享指针。 */
    using SharedDgram = std::shared_ptr<Dgram<>>;
} // namespace Prism::Vless
