/**
 * @file ConnIo.hpp
 * @brief TUIC 连接的 executor、精确读写和 wire frame IO owner。
 */
#pragma once

#include <boost/asio/awaitable.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Tuic/Codec.hpp>
#include <Prism/Protocols/Tuic/Connection/ConnSess.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace Prism::Tuic::detail
{

    namespace Net = boost::asio;

    /**
     * @class ConnIo
     * @brief TUIC 连接的底层 IO 和 wire frame owner。
     * @tparam Memory 会话内存策略
     * @note 实例非线程安全；调用方负责在同一 executor 上串行访问。
     */
    template <Prism::Memory::Restrict Memory>
    class ConnIo final
    {
    public:
        /**
         * @brief 绑定连接会话。
         * @param Session 借用的会话，须比本对象存活更久。
         */
        explicit ConnIo(ConnSess<Memory> &Session) noexcept : Session_(Session)
        {
        }

        /**
         * @brief 禁止复制该会话组件。
         * @param 1 被禁止复制的组件。
         */
        ConnIo(const ConnIo &) = delete;

        /**
         * @brief 禁止复制赋值该会话组件。
         * @param 1 被禁止复制的组件。
         * @return 操作已删除，无法调用。
         */
        auto operator=(const ConnIo &)
            -> ConnIo & = delete;

        /**
         * @brief 获取会话底层载体执行器。
         * @return 底层执行器；没有载体时为空执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor
        {
            return Session_.Executor();
        }

        /**
         * @brief 检查会话是否持有底层载体。
         * @return 有载体时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasUpstream() const noexcept
            -> bool
        {
            return Session_.Underlying() != nullptr;
        }

        /**
         * @brief 获取底层载体共享句柄。
         * @return 载体句柄；没有载体时为空。
         */
        [[nodiscard]] auto Underlying() noexcept
            -> SharedIoCarrier
        {
            return Session_.Underlying();
        }

        /**
         * @brief 获取底层载体共享句柄。
         * @return 载体句柄；没有载体时为空。
         */
        [[nodiscard]] auto Underlying() const noexcept
            -> SharedIoCarrier
        {
            return Session_.Underlying();
        }

        /**
         * @brief 借用底层载体。
         * @return 载体指针；没有载体时为空，移出载体或销毁会话后不得继续借用。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier *
        {
            return Session_.NextLayer();
        }

        /**
         * @brief 借用只读底层载体。
         * @return 载体指针；没有载体时为空，移出载体或销毁会话后不得继续借用。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier *
        {
            return Session_.NextLayer();
        }

        /**
         * @brief 清理连接状态并移出底层载体。
         * @return 原共享句柄；没有载体时为空。
         */
        [[nodiscard]] auto Release()
            -> SharedIoCarrier
        {
            return Session_.Release();
        }

        /**
         * @brief 清理连接状态并请求关闭底层载体。
         * @return 底层关闭结果；没有载体时返回成功。
         * @note 活动退出须另行排空。
         */
        [[nodiscard]] auto Close()
            -> Prism::IoCarrier::ControlResult
        {
            return Session_.Close();
        }

        /**
         * @brief 请求取消底层 I/O 并保留会话状态。
         * @return 底层取消结果；没有载体时返回成功。
         */
        [[nodiscard]] auto Cancel()
            -> Prism::IoCarrier::ControlResult
        {
            return Session_.Cancel();
        }

        /**
         * @brief 将后续协程工作切换到底层执行器。
         * @return 等待派发完成；没有底层载体时直接返回。
         */
        [[nodiscard]] auto DispatchToExecutor()
            -> Net::awaitable<void>
        {
            const auto Upstream = Session_.Underlying();
            if (Upstream)
            {
                co_await Net::dispatch(Upstream->Executor(), Net::use_awaitable);
            }
        }

        /**
         * @brief 读取部分底层数据。
         * @param Buffer 输出缓冲，须保持有效至协程完成。
         * @return 等待读取结束，交付字节数和失败状态；已记录的读取失败优先返回。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            if (ReadFailure_)
            {
                co_return Prism::IoResult{0U, *ReadFailure_};
            }
            if (PendingTerminal_)
            {
                const auto Failure = *PendingTerminal_;
                PendingTerminal_.reset();
                RecordReadFailure(Failure);
                co_return Prism::IoResult{0, Failure};
            }
            const auto Upstream = Session_.Underlying();
            if (!Upstream)
            {
                co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
            }
            const auto Result = co_await Upstream->ReadSome(Buffer);
            if (Result.Failure.Failed())
            {
                RecordReadFailure(Result.Failure);
            }
            co_return Result;
        }

        /**
         * @brief 写入部分底层数据。
         * @param Buffer 输入缓冲，须保持有效且不变至协程完成。
         * @return 等待写入结束，交付字节数和失败状态。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            const auto Upstream = Session_.Underlying();
            if (!Upstream)
            {
                co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
            }
            co_return co_await Upstream->WriteSome(Buffer);
        }

        /**
         * @brief 请求底层载体写半关闭。
         * @param Handler 接收完成结果的回调。
         */
        auto WriteShutdown(Prism::IoCarrier::Completion Handler)
            -> void
        {
            const auto Upstream = Session_.Underlying();
            if (!Upstream)
            {
                Prism::IoCarrier::PostResult(
                    Executor(), std::move(Handler), Prism::IoResult{0, {Prism::Fault::Code::IoError}});
                return;
            }
            Upstream->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 精确读取指定字节数。
         * @param Data 输出缓冲，须保持有效至协程完成。
         * @return 等待读取结束；Bytes 为累计字节数，Failure 保留同次终态。
         */
        [[nodiscard]] auto ReadExact(std::span<std::uint8_t> Data)
            -> Net::awaitable<Prism::IoResult>
        {
            if (ReadFailure_)
            {
                co_return Prism::IoResult{0U, *ReadFailure_};
            }
            if (PendingTerminal_)
            {
                const auto Failure = *PendingTerminal_;
                PendingTerminal_.reset();
                RecordReadFailure(Failure);
                co_return Prism::IoResult{0, Failure};
            }
            const auto Upstream = Session_.Underlying();
            if (!Upstream)
            {
                co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
            }
            co_return co_await ReadExactFrom(Upstream, Data);
        }

        /**
         * @brief 循环短写直至完整提交 wire。
         * @param Upstream 借用的载体句柄，须保持有效至协程完成。
         * @param Data 输入缓冲，须保持有效且不变至协程完成。
         * @return 等待写入结束；载体缺失、零进度、底层失败或字节数越界时为 true，否则为 false。
         */
        [[nodiscard]] static auto SendBytes(
            const SharedIoCarrier &Upstream,
            std::span<const std::uint8_t> Data)
            -> Net::awaitable<bool>
        {
            if (!Upstream)
            {
                co_return true;
            }
            std::size_t Done = 0;
            while (Done < Data.size())
            {
                const auto Part = co_await Upstream->WriteSome(AsBytes(Data.subspan(Done)));
                if (Part.Failure.Failed() || Part.Bytes == 0 || Part.Bytes > Data.size() - Done)
                {
                    co_return true;
                }
                Done += Part.Bytes;
            }
            co_return false;
        }

        /**
         * @brief 从指定载体精确读取。
         * @param Upstream 借用的载体句柄，须保持有效至协程完成。
         * @param Data 输出缓冲，须保持有效至协程完成。
         * @return 等待读取结束，交付累计字节数和同次终态。
         */
        [[nodiscard]] static auto ReadExactFrom(
            const SharedIoCarrier &Upstream,
            std::span<std::uint8_t> Data)
            -> Net::awaitable<Prism::IoResult>
        {
            Prism::IoResult Result{};
            if (!Upstream)
            {
                Result.Failure = {Prism::Fault::Code::IoError};
                co_return Result;
            }
            while (Result.Bytes < Data.size())
            {
                const auto Remaining = Data.size() - Result.Bytes;
                const auto Part = co_await Upstream->ReadSome(
                    AsBytes(Data.subspan(Result.Bytes)));
                if (Part.Bytes > Remaining)
                {
                    Result.Failure = {
                        Prism::Fault::Code::InvalidArgument, Part.Failure.Native};
                    co_return Result;
                }
                Result.Bytes += Part.Bytes;
                Result.Failure = Part.Failure;
                if (Result.Failure.Failed())
                {
                    co_return Result;
                }
                if (Part.Bytes == 0U)
                {
                    Result.Failure = {Prism::Fault::Code::WouldBlock};
                    co_return Result;
                }
            }
            co_return Result;
        }

        /**
         * @brief 读取 TUIC 帧头及 Connect 或 Packet 字段。
         * @param[out] MessageValue 输出消息，须保持有效至协程完成；失败时可能已部分写入。
         * @return 等待读取结束；成功返回 None，读取或格式错误时返回对应错误。
         * @details 其他命令只读取公共帧头。
         */
        [[nodiscard]] auto ReadFrame(Message &MessageValue)
            -> Net::awaitable<Error>
        {
            std::array<std::uint8_t, 2> Head{};
            const auto HeadError = co_await ReadFrameField(
                std::span<std::uint8_t>(Head), false);
            if (HeadError != Error::None)
            {
                co_return HeadError;
            }
            if (Head[0] != ProtocolVersion)
            {
                co_return Error::BadMagic;
            }
            MessageValue.Cmd = Head[1];
            if (MessageValue.Cmd == CmdPacket)
            {
                std::array<std::uint8_t, 8> PacketHeader{};
                const auto HeaderError = co_await ReadFrameField(
                    std::span<std::uint8_t>(PacketHeader), false);
                if (HeaderError != Error::None)
                {
                    co_return HeaderError;
                }
                MessageValue.AssocId =
                    static_cast<std::uint16_t>(PacketHeader[0]) << 8 | PacketHeader[1];
                MessageValue.PktId =
                    static_cast<std::uint16_t>(PacketHeader[2]) << 8 | PacketHeader[3];
                MessageValue.FragTotal = PacketHeader[4];
                MessageValue.FragId = PacketHeader[5];
                MessageValue.Size =
                    static_cast<std::uint16_t>(PacketHeader[6]) << 8 | PacketHeader[7];
                if (MessageValue.FragTotal == 0 || MessageValue.FragId >= MessageValue.FragTotal)
                {
                    co_return Error::BadMessage;
                }
            }
            if (MessageValue.Cmd == CmdConnect || MessageValue.Cmd == CmdPacket)
            {
                std::array<std::uint8_t, 1> Atyp{};
                const auto IsPacketContinuation =
                    MessageValue.Cmd == CmdPacket && MessageValue.FragId != 0;
                const auto AtypError = co_await ReadFrameField(
                    std::span<std::uint8_t>(Atyp),
                    IsPacketContinuation && MessageValue.Size == 0U);
                if (AtypError != Error::None)
                {
                    co_return AtypError;
                }
                if (IsPacketContinuation)
                {
                    if (Atyp[0] != static_cast<std::uint8_t>(AddressType::None))
                    {
                        co_return Error::BadMessage;
                    }
                    MessageValue.dst.Type = AddressType::None;
                    MessageValue.dst.Host.clear();
                    MessageValue.dst.Port = 0;
                }
                else
                {
                    MessageValue.dst.Type = static_cast<AddressType>(Atyp[0]);
                    std::optional<Prism::Fault::Failure> AddressFailure;
                    const auto AddressError = co_await ReadAddressBody(
                        MessageValue.dst, AddressFailure);
                    if (AddressFailure)
                    {
                        co_return ReadFailureToError(*AddressFailure);
                    }
                    if (AddressError != Error::None)
                    {
                        co_return AddressError;
                    }
                    std::array<std::uint8_t, 2> Port{};
                    const auto PortError = co_await ReadFrameField(
                        std::span<std::uint8_t>(Port),
                        MessageValue.Cmd == CmdConnect || MessageValue.Size == 0U);
                    if (PortError != Error::None)
                    {
                        co_return PortError;
                    }
                    MessageValue.dst.Port =
                        static_cast<std::uint16_t>(Port[0]) << 8 | Port[1];
                }
            }
            if (MessageValue.Cmd == CmdPacket)
            {
                if (MessageValue.FragId == 0)
                {
                    if (MessageValue.dst.Type == AddressType::None)
                    {
                        co_return Error::BadMessage;
                    }
                }
                else if (MessageValue.dst.Type != AddressType::None)
                {
                    co_return Error::BadMessage;
                }
                std::vector<std::uint8_t> Payload(MessageValue.Size);
                if (!Payload.empty())
                {
                    const auto PayloadError = co_await ReadFrameField(
                        std::span<std::uint8_t>(Payload), true);
                    if (PayloadError != Error::None)
                    {
                        co_return PayloadError;
                    }
                }
                MessageValue.payload.assign(Payload.begin(), Payload.end());
            }
            co_return Error::None;
        }

        /**
         * @brief 读取消息地址体并保存读取失败。
         * @param[in,out] AddressValue 接收地址体，须保持有效至协程结束。
         * @param[in,out] ReadFailure 接收读取失败，须保持有效至协程结束。
         * @return 等待读取结束，返回地址解析状态。
         */
        [[nodiscard]] auto ReadAddressBody(
            Address &AddressValue,
            std::optional<Prism::Fault::Failure> &ReadFailure)
            -> Net::awaitable<Error>
        {
            return Prism::Protocol::Common::ReadAddressBody(
                AddressValue,
                [this, &ReadFailure](std::span<std::uint8_t> Buffer) -> Net::awaitable<bool>
                {
                    const auto Result = co_await ReadExact(Buffer);
                    if (Result.Failure.Failed())
                    {
                        PreserveAddressReadFailure(ReadFailure, Result.Failure);
                    }
                    co_return Result.Failure.Failed() ||
                        Result.Bytes != Buffer.size();
                });
        }

    private:
        /**
         * @brief 记录首个读取失败。
         * @param Failure 待记录的失败；成功值不改变记录。
         */
        auto RecordReadFailure(const Prism::Fault::Failure &Failure) noexcept
            -> void
        {
            if (!ReadFailure_ && Failure.Failed())
            {
                ReadFailure_ = Failure;
            }
        }

        /**
         * @brief 同时保存地址读取和会话读取失败。
         * @param[out] AddressFailure 接收本次地址读取失败。
         * @param ReadTerminal 本次读取的失败。
         */
        auto PreserveAddressReadFailure(
            std::optional<Prism::Fault::Failure> &AddressFailure,
            const Prism::Fault::Failure &ReadTerminal) noexcept
            -> void
        {
            RecordReadFailure(ReadTerminal);
            AddressFailure = ReadTerminal;
        }

        /**
         * @brief 精确读取帧字段并处理同次读取终态。
         * @param Data 借用的输出缓冲，须保持有效至协程结束。
         * @param IsFinalField 是否为当前帧的最后一个字段。
         * @return 等待字段读取；成功返回 None，否则返回映射后的错误。
         * @note 完整末字段的终态留给后续读取。
         */
        [[nodiscard]] auto ReadFrameField(
            std::span<std::uint8_t> Data,
            const bool IsFinalField)
            -> Net::awaitable<Error>
        {
            const auto Result = co_await ReadExact(Data);
            if (Result.Bytes != Data.size())
            {
                if (Result.Failure.Failed())
                {
                    RecordReadFailure(Result.Failure);
                    co_return ReadFailureToError(Result.Failure);
                }
                co_return Error::UnexpectedEof;
            }
            if (Result.Failure.Failed())
            {
                if (!IsFinalField)
                {
                    RecordReadFailure(Result.Failure);
                    co_return ReadFailureToError(Result.Failure);
                }
                PendingTerminal_ = Result.Failure;
            }
            co_return Error::None;
        }

        /**
         * @brief 将读取失败映射为 TUIC 错误。
         * @param Failure 待映射的读取失败。
         * @return EOF、取消和超时使用对应协议错误，其他失败映射为 IoError。
         */
        [[nodiscard]] static auto ReadFailureToError(
            const Prism::Fault::Failure &Failure) noexcept
            -> Error
        {
            switch (Failure.Code)
            {
            case Prism::Fault::Code::Eof: return Error::UnexpectedEof;
            case Prism::Fault::Code::Canceled: return Error::Canceled;
            case Prism::Fault::Code::Timeout: return Error::Timeout;
            default: return Error::IoError;
            }
        }

        /** @brief 借用的会话状态。 */
        ConnSess<Memory> &Session_;
        /** @brief 已完成帧的末字段随附终态。 */
        std::optional<Prism::Fault::Failure> PendingTerminal_{};
        /** @brief 首个需要持续返回的读取失败。 */
        std::optional<Prism::Fault::Failure> ReadFailure_{};
    };

} // namespace Prism::Tuic::detail
