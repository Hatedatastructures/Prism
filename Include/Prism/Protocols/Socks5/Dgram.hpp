/**
 * @file Dgram.hpp
 * @brief SOCKS5 UDP 格式字节的流承载适配器。
 * @details 提供地址头编解码和载荷读写。
 */

#pragma once
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include <Prism/Foundation/Memory/Container.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Protocols/Socks5/AddrCodec.hpp>
#include <Prism/Protocols/Socks5/AuthCodec.hpp>
#include <Prism/Protocols/Socks5/MsgCodec.hpp>
#include <Prism/Protocols/Socks5/Types.hpp>

namespace Prism::Socks5
{

    namespace Net = boost::asio;

    /**
     * @class Dgram
     * @brief 在底层流上读写 SOCKS5 UDP 格式数据。
     * @tparam Memory 会话内存策略。
     * @details 持有底层承载的共享所有权。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    class Dgram : public Prism::IoCarrier
    {
    public:
        /// 内存策略类型（对外暴露）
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
         * @brief 获取执行器（委托底层流连接）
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
         * @brief 编码并写出一个 SOCKS5 UDP 格式报文。
         * @param Destination 按值持有的目标地址，协程帧独立持有其值。
         * @param Payload 借用载荷；调用方须保持其存储有效且不变，直到 awaitable 完成。
         * @return 等待发送尝试结束；完整写入返回 None，未打开、地址无效或写入失败时返回对应错误。
         * @details 同方向发送须串行。
         * @note Cancel() 请求取消；Close() 向下层转交最终关闭，成功仅表示命令已接管。
         *       释放 owner 前须等待本层及下层各自 Activity()->Drain()。
         */
        [[nodiscard]] auto AsyncSendTo(Address Destination, std::span<const std::uint8_t> Payload)
            -> Net::awaitable<Error>
        {
            if (!NextLayer_)
            {
                co_return Error::NotOpen;
            }
            BuildUdpDatagram(Destination, Payload, TxWire_);
            if (TxWire_.empty())
            {
                co_return Error::BadAddress;
            }
            std::size_t Done = 0;
            while (Done < TxWire_.size())
            {
                const auto Part =
                    co_await WriteSome(AsBytes(std::span<const std::uint8_t>(TxWire_)).subspan(Done));
                if (Part.Failure.Failed())
                {
                    co_return Error::IoError;
                }
                if (Part.Bytes == 0)
                {
                    co_return Error::BrokenPipe; // 底层零字节写入，防死循环
                }
                if (Part.Bytes > TxWire_.size() - Done)
                {
                    co_return Error::BadLength;
                }
                Done += Part.Bytes;
            }
            co_return Error::None;
        }

        /**
         * @brief 读取 SOCKS5 UDP 地址头和一次载荷。
         * @param[out] Source 输出源地址，须保持有效至协程结束；失败时可能已部分修改。
         * @param[out] Payload 输出本次读取的载荷，须保持有效至协程结束。
         * @return 等待地址和一次载荷读取；成功返回 None，失败返回未打开、格式或传输错误。
         * @details 载荷只读取一次，最多 512 字节。
         */
        [[nodiscard]] auto AsyncReceiveFrom(Address& Source, std::vector<std::uint8_t>& Payload)
            -> Net::awaitable<Error>
        {
            if (!NextLayer_)
            {
                co_return Error::NotOpen;
            }
            // 1. RSV(2) + FRAG(1)
            std::array<std::uint8_t, 3> Head{};
            const auto HeadError = co_await ReadExact(std::span<std::uint8_t>(Head));
            if (HeadError != Error::None)
                co_return HeadError;
            if (Head[0] != 0 || Head[1] != 0 || Head[2] != 0)
            {
                co_return Error::BadMessage;
            }

            // 2. ATYP + ADDR + PORT
            std::array<std::uint8_t, 1> AddressTypeByte{};
            const auto AtypError = co_await ReadExact(std::span<std::uint8_t>(AddressTypeByte));
            if (AtypError != Error::None)
                co_return AtypError;
            Source.Type = static_cast<AddressType>(AddressTypeByte[0]);
            const auto AddressError = co_await ReadAddressBody(Source);
            if (AddressError != Error::None)
            {
                co_return AddressError;
            }
            std::array<std::uint8_t, 2> Port{};
            const auto PortError = co_await ReadExact(std::span<std::uint8_t>(Port));
            if (PortError != Error::None)
                co_return PortError;
            Source.Port = static_cast<std::uint16_t>(Port[0]) << 8 | Port[1];

            // 3. 读取一次载荷，最多交付 512 字节。
            std::array<std::uint8_t, 512> Chunk{};
            const auto Part = co_await ReadSome(AsBytes(std::span<std::uint8_t>(Chunk)));
            if (Part.Failure.Failed())
            {
                if (Part.Failure.Code == Prism::Fault::Code::Eof)
                {
                    co_return Error::UnexpectedEof;
                }
                co_return Error::IoError;
            }
            if (Part.Bytes == 0)
            {
                co_return Error::UnexpectedEof;
            }
            if (Part.Bytes > Chunk.size())
            {
                co_return Error::BadLength;
            }
            Payload.assign(Chunk.begin(), Chunk.begin() + static_cast<std::ptrdiff_t>(Part.Bytes));
            co_return Error::None;
        }

        /**
         * @brief 透传读取（底层流原样）
         * @param[out] Buffer 借用的输出缓冲，须保持有效至 Handler 返回。
         * @param Handler 接收读取字节数和失败；无底层时报告 IoError。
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
            if (!NextLayer_)
            {
                return {};
            }
            return NextLayer_->Close();
        }

        /**
         * @brief 取消挂起操作
         * @return 底层取消请求的结果；无底层时成功。
         * @note 此操作不负责最终关闭。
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
         * @brief 精确读取指定字节数
         * @param[out] Destination 借用的输出缓冲，须保持有效至协程结束。
         * @return 等待读取结束；完整读取返回 None，失败或零进度返回 IoError，越界返回 BadLength。
         */
        [[nodiscard]] auto ReadExact(std::span<std::uint8_t> Destination)
            -> Net::awaitable<Error>
        {
            std::size_t Done = 0;
            while (Done < Destination.size())
            {
                const auto Part = co_await ReadSome(AsBytes(Destination.subspan(Done)));
                if (Part.Failure.Failed() || Part.Bytes == 0)
                {
                    co_return Error::IoError;
                }
                if (Part.Bytes > Destination.size() - Done)
                {
                    co_return Error::BadLength;
                }
                Done += Part.Bytes;
            }
            co_return Error::None;
        }

        /**
         * @brief 读取地址体（ATYP 已由调用方解析）
         * @param[in,out] AddressValue 已设置类型的地址，借用至协程结束；失败时可能已修改。
         * @return 等待读取结束；成功返回 None，读取失败返回 IoError，地址无效返回 BadMessage。
         * @note 委托 Socks5::ReadAddressBody，并由本层精确读取器供数。
         */
        [[nodiscard]] auto ReadAddressBody(Address& AddressValue)
            -> Net::awaitable<Error>
        {
            return Prism::Socks5::ReadAddressBody(
                AddressValue, [this](std::span<std::uint8_t> Destination) -> Net::awaitable<bool>
                { co_return (co_await ReadExact(Destination)) != Error::None; });
        }

        /** @brief 底层流连接（嵌入，同一条 TCP）。 */
        SharedIoCarrier NextLayer_;
        /** @brief 会话内存策略（Arena，热路径零释放分配）。 */
        Memory Mem_;
        /** @brief 发送缓冲（Arena 复用，热路径零分配）。 */
        typename Memory::template Buffer<std::uint8_t> TxWire_{
            Mem_.Arena()};
    };

    /// 包连接共享指针（默认内存策略）
    using SharedDgram = std::shared_ptr<Dgram<>>;

} // namespace Prism::Socks5
