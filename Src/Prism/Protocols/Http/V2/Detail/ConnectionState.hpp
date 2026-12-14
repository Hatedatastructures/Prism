/**
 * @file ConnectionState.hpp
 * @brief HTTP/2 连接级输入、输出和流控状态。
 * @details 帧语义与流操作由其他组件处理。
 * @note FrameProc 处理帧语义，StreamCtrl 管理流表。
 */

#pragma once

#include <Prism/Protocols/Http/V2/Wire/Frame.hpp>

#include <boost/asio/any_io_executor.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Http2::Detail
{

    namespace Net = boost::asio;

    /**
     * @class ConnState
     * @brief 持有单条 HTTP/2 连接的传输级状态。
     * @details 完整帧交由调用方的处理器解释。
     */
    class ConnState final
    {
    public:
        /**
         * @brief 创建连接级状态。
         * @param Executor 用于驱动连接的执行器。
         * @param IsServer 是否按服务端角色处理连接前导码。
         */
        explicit ConnState(Net::any_io_executor Executor, bool IsServer)
            : Ex_(std::move(Executor)), IsServer_(IsServer)
        {
        }

        /**
         * @brief 获取连接使用的执行器。
         * @return 执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor
        {
            return Ex_;
        }

        /**
         * @brief 查询连接的服务端角色。
         * @return 服务端返回 true，客户端返回 false。
         */
        [[nodiscard]] auto IsServer() const noexcept
            -> bool
        {
            return IsServer_;
        }

        /**
         * @brief 获取连接发送窗口。
         * @return 窗口的可写引用，本对象存活期间有效。
         */
        [[nodiscard]] auto ConnectionSendWindow() noexcept
            -> std::int64_t&
        {
            return ConnectionSendWindow_;
        }

        /**
         * @brief 获取连接接收窗口。
         * @return 窗口的可写引用，本对象存活期间有效。
         */
        [[nodiscard]] auto ConnectionReceiveWindow() noexcept
            -> std::uint32_t&
        {
            return ConnectionReceiveWindow_;
        }

        /**
         * @brief 查询本端允许接收的帧载荷上限。
         * @return 帧载荷上限，以字节计。
         */
        [[nodiscard]] auto LocalMaxFrameSize() const noexcept
            -> std::uint32_t
        {
            return LocalMaxFrameSize_;
        }

        /**
         * @brief 设置本端允许接收的帧载荷上限。
         * @param Value 帧载荷上限，以字节计。
         */
        auto SetLocalMaxFrameSize(const std::uint32_t Value) noexcept
            -> void
        {
            LocalMaxFrameSize_ = Value;
        }

        /**
         * @brief 尝试将帧构建并放入连接输出队列。
         * @param Parameters 帧头和载荷参数，调用期间借用。
         * @note 帧构建失败时不会追加字节，但仍会设置待收集标志。
         */
        auto QueueFrame(const FrameParameters& Parameters)
            -> void;

        /**
         * @brief 为批量帧提交预留输出容量。
         * @param AdditionalBytes 需要追加的字节数。
         * @note 不改变队列字节或流控状态。
         * @throws std::length_error 追加后超过缓冲区容量上限时抛出。
         */
        auto ReserveOutputBytes(std::size_t AdditionalBytes)
            -> void;

        /**
         * @brief 查询待发送帧的字节数。
         * @return 输出队列的字节数。
         */
        [[nodiscard]] auto PendingOutputBytes() const noexcept
            -> std::size_t
        {
            return PendingOutputBytes_;
        }

        /**
         * @brief 查询待发送的非 DATA 帧字节数。
         * @return 输出队列中非 DATA 帧的字节数。
         */
        [[nodiscard]] auto PendingControlBytes() const noexcept
            -> std::size_t
        {
            return PendingControlBytes_;
        }

        /**
         * @brief 解析输入并将完整帧交给处理器。
         * @tparam FrameSink 提供 ValidateHeaderSequence 和 Dispatch 的处理器类型。
         * @param Data 待解析的字节，调用期间借用；未完成的帧保存在连接缓冲中。
         * @param[out] ErrorCode 接收解析或帧处理错误；成功时清除。
         * @param Sink 校验帧顺序并处理完整帧的对象，调用期间借用。
         * @return 成功接收或等待更多字节返回 true；帧无效或处理失败返回 false。
         */
        template <typename FrameSink>
        [[nodiscard]] auto Feed(std::span<const std::byte> Data, std::error_code& ErrorCode, FrameSink& Sink)
            -> bool
        {
            if (RxOffset_ != 0U && (RxOffset_ >= RxBuffer_.size() || RxOffset_ >= 32768U))
            {
                CompactRxBuffer();
            }
            RxBuffer_.insert(RxBuffer_.end(), Data.begin(), Data.end());
            std::size_t Consumed = 0U;

            /** @brief 离开作用域时推进接收偏移，全消费或超过阈值时再压实，消除每次 Feed 的 O(N) memmove。 */
            struct PrefixCleanup final
            {
                /** @brief 接收缓冲与游标所属的连接状态。 */
                ConnState& Owner;
                /** @brief 本次已识别并处理的字节数。 */
                const std::size_t& Count;

                /** @brief 推进游标并在适当时机压实。 */
                ~PrefixCleanup() noexcept
                {
                    if (Count != 0U)
                    {
                        Owner.RxOffset_ += Count;
                        if (Owner.RxOffset_ >= Owner.RxBuffer_.size())
                        {
                            Owner.RxBuffer_.clear();
                            Owner.RxOffset_ = 0U;
                        }
                        else if (Owner.RxOffset_ >= 32768U)
                        {
                            Owner.CompactRxBuffer();
                        }
                    }
                }
            } Cleanup{*this, Consumed};

            const auto ActiveRx = [&]() noexcept -> std::span<const std::byte>
            {
                return std::span<const std::byte>(RxBuffer_).subspan(RxOffset_);
            };

            if (IsServer_ && !PrefaceChecked_)
            {
                constexpr std::string_view Preface{"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"};
                const auto Window = ActiveRx();
                const auto Count = (std::min)(Window.size(), Preface.size());
                for (std::size_t Index = 0; Index < Count; ++Index)
                {
                    if (std::to_integer<char>(Window[Index]) != Preface[Index])
                    {
                        ErrorCode = make_error_code(Error::ProtocolError);
                        return false;
                    }
                }
                if (!PrefaceChecked_)
                {
                    if (Window.size() < Preface.size())
                    {
                        ErrorCode.clear();
                        return true;
                    }
                    Consumed = Preface.size();
                    PrefaceChecked_ = true;
                }
            }
            while (ActiveRx().size() - Consumed >= FrameHeaderSize)
            {
                const auto Remaining = ActiveRx().subspan(Consumed);
                const auto Header = ParseFrameHeader(Remaining);
                if (!Header)
                {
                    ErrorCode = make_error_code(Error::NeedMore);
                    return false;
                }
                if (!Sink.ValidateHeaderSequence(*Header, ErrorCode))
                {
                    return false;
                }
                if (Header->Length > LocalMaxFrameSize_)
                {
                    ErrorCode = make_error_code(Error::BadLength);
                    return false;
                }
                if (!HasValidFrameLength(*Header))
                {
                    ErrorCode = make_error_code(Error::BadLength);
                    return false;
                }
                if (Remaining.size() < FrameHeaderSize + Header->Length)
                {
                    break;
                }
                const auto Payload = Remaining.subspan(FrameHeaderSize, Header->Length);
                const auto Result = Sink.Dispatch(*Header, Payload, ErrorCode);
                Consumed += FrameHeaderSize + Header->Length;
                if (!Result)
                {
                    return false;
                }
            }
            ErrorCode.clear();
            return true;
        }

        /**
         * @brief 收集待发送帧，客户端首次输出包含连接前导码。
         * @param[in,out] Output 接收待发送字节，保留原有内容。
         * @return 设置了待收集标志时返回 true，否则返回 false。
         * @note 构建失败也会设置该标志，返回 true 不保证有帧字节。
         */
        [[nodiscard]] auto Collect(std::vector<std::byte>& Output)
            -> bool;

        /**
         * @brief 收集待发送帧，并在允许时复用空输出的容量。
         * @param[in,out] Output 接收待发送字节，保留原有内容。
         * @param MaxRetainedBytes 允许复用的输出容量上限，以字节计。
         * @return 设置了待收集标志时返回 true，否则返回 false。
         * @note 构建失败也会设置该标志，返回 true 不保证有帧字节。
         */
        [[nodiscard]] auto CollectReusable(std::vector<std::byte>& Output, std::size_t MaxRetainedBytes)
            -> bool;

    private:
        /**
         * @brief 把待发送帧移入调用方缓冲并清除待收集状态。
         * @param[in,out] Output 接收待发送字节，保留原有内容。
         * @param MaxRetainedBytes 空输出可复用的容量上限，以字节计。
         * @return 有待收集标记时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CollectImpl(std::vector<std::byte>& Output, std::size_t MaxRetainedBytes)
            -> bool;

        /** @brief 驱动连接状态使用的执行器。 */
        Net::any_io_executor Ex_;
        /** @brief 当前连接是否按服务端角色运行。 */
        bool IsServer_{false};
        /** @brief 服务端是否已校验完整客户端连接前导码。 */
        bool PrefaceChecked_{false};
        /** @brief 客户端是否已产出连接前导码。 */
        bool PrefaceSent_{false};
        /** @brief 压实已消费的接收缓冲前缀并归零游标。 */
        auto CompactRxBuffer() noexcept
            -> void
        {
            if (RxOffset_ == 0U)
            {
                return;
            }
            if (RxOffset_ >= RxBuffer_.size())
            {
                RxBuffer_.clear();
            }
            else
            {
                const auto Remaining = RxBuffer_.size() - RxOffset_;
                std::memmove(RxBuffer_.data(), RxBuffer_.data() + RxOffset_, Remaining);
                RxBuffer_.resize(Remaining);
            }
            RxOffset_ = 0U;
        }

        /** @brief 保存跨读取的未完整帧或连接前导码。 */
        std::vector<std::byte> RxBuffer_;
        /** @brief RxBuffer_ 中尚未消费字节的起始偏移。 */
        std::size_t RxOffset_{0U};
        /** @brief 保存尚未移交给调用方的出站帧。 */
        std::vector<std::byte> TxBuffer_;
        /** @brief 是否已请求收集，包含构建失败后的收集标志。 */
        bool PendingFrame_{false};
        /** @brief 当前 TxBuffer 中的总帧字节数。 */
        std::size_t PendingOutputBytes_{0};
        /** @brief 当前 TxBuffer 中的非 DATA 帧字节数。 */
        std::size_t PendingControlBytes_{0};
        /** @brief 连接级发送窗口，以字节计。 */
        std::int64_t ConnectionSendWindow_{DefaultInitialWindow};
        /** @brief 连接级接收窗口，以字节计。 */
        std::uint32_t ConnectionReceiveWindow_{DefaultInitialWindow};
        /** @brief 本端允许接收的最大帧载荷，以字节计。 */
        std::uint32_t LocalMaxFrameSize_{DefaultFramePayload};
    };

} // namespace Prism::Http2::Detail
