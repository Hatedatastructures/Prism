/**
 * @file CarrOwner.hpp
 * @brief TrustTunnel HTTP/2 carrier 生命周期、关闭与真实物理排空。
 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Fault/FailState.hpp>
#include <Prism/Foundation/Executor/CloseStore.hpp>
#include <Prism/Foundation/Executor/IoCtxOwner.hpp>
#include <Prism/Foundation/Executor/ExecReaper.hpp>
#include <Prism/Contract/Ingress/InboundAdm.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/Http2/H2Carrier.hpp>
#include <Prism/Protocols/Http2/Detail/WirePump.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Transport/Encrypted.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl/error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/strand.hpp>

#include <atomic>
#include <chrono>
#include <exception>
#include <expected>
#include <memory>
#include <system_error>
#include <utility>

namespace Prism::Trusttunnel
{
    /** @brief TrustTunnel 认证配置的共享代次。 */
    struct WireAuth;

    /** @brief 认证完成后交给上层使用的运输载体。 */
    class AuthenticatedTransport;
}

namespace Prism::Trusttunnel::Detail
{
    namespace Net = boost::asio;

    /** @brief HTTP/2 服务端驱动的共享状态。 */
    struct Http2DriverParameters;
    /** @brief 通知 driver 完成或关闭等待者的一次性通道。 */
    using CarrierClosedChannel = Net::experimental::channel<void(boost::system::error_code)>;
    /** @brief 串行化并发 Drain 的容量为一的令牌通道。 */
    using CarrierDrainGate = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

    /**
     * @struct CarrierLifecycle
     * @brief TrustTunnel carrier driver 的完成通知与弱观察句柄。
     * @details 驱动完成或启动失败后通知等待者。
     */
    struct CarrierLifecycle final
    {
        /**
         * @brief 在指定执行器创建完成通知与 Drain 门闩。
         * @param Executor 通道和接收方使用的执行器。
         */
        explicit CarrierLifecycle(Net::any_io_executor Executor);

        /** @brief driver 完成后通知 WaitDriver 的通道。 */
        std::shared_ptr<CarrierClosedChannel> Closed;
        /** @brief 持有令牌期间独占一次物理排空。 */
        std::shared_ptr<CarrierDrainGate> DrainGate;
        /** @brief 白盒测试观察的 driver 状态弱引用。 */
        std::weak_ptr<const Http2DriverParameters> DriverState;
        /** @brief 双方 END_STREAM 完成后的物理拆除窗口。 */
        std::weak_ptr<H2Carrier> Transport;
        /** @brief 过滤拆除噪声后保留的首个真实失败。 */
        Prism::Fault::FailState FirstFailure;
        /** @brief driver 是否已受理启动。 */
        std::atomic<bool> DriverStarted{false};
        /** @brief driver 协程是否已交付完成回执。 */
        std::atomic<bool> DriverCompleted{false};
        /** @brief 本端已发起 clean Close；只用于抑制由该动作取消挂起读取产生的 Canceled。 */
        std::atomic<bool> Closing{false};
        /** @brief 全部物理层是否已完成一次成功排空。 */
        std::atomic<bool> LayersDrained{false};
        /** @brief Transport 活动与关闭状态是否满足退休条件。 */
        std::atomic<bool> TransportDrained{false};
        /** @brief wire 写泵是否已真实退栈。 */
        std::atomic<bool> WireDrained{false};
        /** @brief 加密载体活动与关闭状态是否满足退休条件。 */
        std::atomic<bool> EncryptedDrained{false};
        /** @brief 最近一次排空时的 Transport 活动退休状态。 */
        std::atomic<bool> TransportActivityRetired{false};
        /** @brief 最近一次排空时的 Transport 开放状态。 */
        std::atomic<bool> TransportOpen{true};
        /** @brief 最近一次排空时的 Encrypted 活动退休状态。 */
        std::atomic<bool> EncryptedActivityRetired{false};
        /** @brief 最近一次排空时的 Encrypted 开放状态。 */
        std::atomic<bool> EncryptedOpen{true};
        /** @brief 全部物理资源与认证代次是否已释放。 */
        std::atomic<bool> Retired{false};

        /**
         * @brief 过滤拆除噪声后保留首个真实失败。
         * @param Value 要记录或忽略的失败。
         */
        auto RecordFailure(const Prism::Fault::Failure Value) noexcept
            -> void;

        /**
         * @brief 判断失败是否属于连接拆除阶段的取消或中止。
         * @param Value 待分类的失败。
         * @return 属于可忽略拆除终态时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsTeardownFailure(const Prism::Fault::Failure Value) noexcept
            -> bool
        {
            if (Value.Code != Prism::Fault::Code::Eof && Value.Code != Prism::Fault::Code::Canceled &&
                Value.Code != Prism::Fault::Code::ConnectionAborted &&
                Value.Code != Prism::Fault::Code::ConnectionReset &&
                Value.Code != Prism::Fault::Code::IoError)
                return false;
            if (!Value.Native)
                return Value.Code != Prism::Fault::Code::IoError;
            // 调用方已确认双向 END_STREAM，TLS 缺失 close_notify 不再截断 HTTP/2 业务数据。
            if (Value.Native ==
                static_cast<std::error_code>(
                    Net::ssl::error::make_error_code(Net::ssl::error::stream_truncated)))
                return true;
#ifdef _WIN32
            // Windows 的 native socket 关闭竞态可能落在 system category：
            // 995=ERROR_OPERATION_ABORTED, 1236=ERROR_CONNECTION_ABORTED,
            // 10054=WSAECONNRESET, 10053=WSAECONNABORTED。
            switch (Value.Native.value())
            {
            case 995:
            case 1236:
            case 10053:
            case 10054:
                return true;
            default:
                break;
            }
#endif
            return Value.Native ==
                static_cast<std::error_code>(Net::error::make_error_code(Net::error::operation_aborted)) ||
                Value.Native ==
                static_cast<std::error_code>(Net::error::make_error_code(Net::error::connection_aborted)) ||
                Value.Native ==
                static_cast<std::error_code>(Net::error::make_error_code(Net::error::connection_reset)) ||
                Value.Native == static_cast<std::error_code>(Net::error::make_error_code(Net::error::eof)) ||
                Value.Native == std::make_error_code(std::errc::operation_canceled) ||
                Value.Native == std::make_error_code(std::errc::connection_aborted) ||
                Value.Native == std::make_error_code(std::errc::connection_reset);
        }

        /**
         * @brief 查询关闭标记和失败是否符合本地拆除条件。
         * @param Value 待分类的失败。
         * @return Closing 已设置且属于拆除终态时返回 true。
         */
        [[nodiscard]] auto IsLocalCloseCancellation(const Prism::Fault::Failure Value) const noexcept
            -> bool
        {
            if (!Closing.load(std::memory_order_acquire))
                return false;
            return IsTeardownFailure(Value);
        }

        /**
         * @brief 查询过滤后的首个真实失败。
         * @return 已记录的首个失败；无失败时返回成功值。
         */
        [[nodiscard]] auto Failure() const noexcept
            -> Prism::Fault::Failure
        {
            return FirstFailure.Load();
        }

        /** @brief 标记 driver 已受理启动。 */
        auto StartDriver() noexcept
            -> void;

        /** @brief 标记 driver 完成并唤醒 WaitDriver。 */
        auto CompleteDriver() noexcept
            -> void;

        /**
         * @brief 等待已启动 driver 完成。
         * @return 等待结束后返回首个真实失败；无失败时返回成功，未启动时不等待。
         */
        [[nodiscard]] auto WaitDriver()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
    };

    /** @brief TrustTunnel H2 最终关闭者的实际 stream、writer、TLS 与 driver 层。 */
    struct CarrierOwnerLayers final
    {
        /** @brief H2 CONNECT 流和上层读写载体。 */
        std::shared_ptr<H2Carrier> Transport;
        /** @brief 唯一 wire 写泵。 */
        std::shared_ptr<Prism::Http2::Detail::WirePump> Wire;
        /** @brief TLS 加密载体。 */
        std::shared_ptr<Prism::Transport::Encrypted> Encrypted;
        /** @brief driver、Drain 和退休状态。 */
        std::shared_ptr<CarrierLifecycle> Lifecycle;
        /** @brief accepted generation pin；仅 Retire 在完整物理退休后释放。 */
        std::shared_ptr<const Prism::Trusttunnel::WireAuth> Binding;
    };

    /**
     * @brief 持有并关闭 HTTP/2 流、写入器和 TLS 承载。
     * @details 各层退休后释放绑定的配置代次。
     */
    struct CarrOwner final : Prism::Executor::ClosingResource, std::enable_shared_from_this<CarrOwner>
    {
        /**
         * @brief 接管 H2、wire、TLS 和生命周期层。
         * @param Layers 按值移交的完整资源层。
         */
        explicit CarrOwner(CarrierOwnerLayers Layers);

        /** @brief H2 CONNECT 流和上层读写载体。 */
        std::shared_ptr<H2Carrier> Transport;
        /** @brief 本 carrier 的唯一 wire 写泵。 */
        std::shared_ptr<Prism::Http2::Detail::WirePump> Wire;
        /** @brief 本 carrier 的 TLS 加密层。 */
        std::shared_ptr<Prism::Transport::Encrypted> Encrypted;
        /** @brief driver、Drain 和退休状态。 */
        std::shared_ptr<CarrierLifecycle> Lifecycle;
        /** @brief generation pin；仅 Retire 在完整物理退休后释放。 */
        std::shared_ptr<const Prism::Trusttunnel::WireAuth> Binding;

        /** @brief 保活载体所有者并请求重试退休。 */
        struct RetryCommand final
        {
            /** @brief 保活到回收命令开始执行。 */
            std::shared_ptr<CarrOwner> Owner;

            /** @brief 在原回收执行器启动一次 Drain 重试。 */
            auto operator()() noexcept
                -> void;
        };

        /** @brief 保活载体所有者并处理退休重试的完成结果。 */
        struct RetryCompletion final
        {
            /** @brief 完成回调期间保活载体。 */
            std::shared_ptr<CarrOwner> Owner;

            /**
             * @brief 处理一次后台 Drain 重试结果。
             * @param Exception 协程未捕获异常。
             * @param Result 本次 Drain 结果。
             */
            auto operator()(std::exception_ptr Exception,
                            std::expected<void, Prism::Fault::Failure> Result) const noexcept
                -> void;
        };

        /**
         * @brief 返回冷构造时绑定的实际载体执行域。
         * @return Transport、Encrypted 或生命周期通道的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor
        {
            if (Transport)
                return Transport->Executor();
            if (Encrypted)
                return Encrypted->Executor();
            return Lifecycle->Closed->get_executor();
        }

        /**
         * @brief 查询 driver、writer、TLS 与 H2 stream 是否全部退休。
         * @return 生命周期发布最终退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Lifecycle && Lifecycle->Retired.load(std::memory_order_acquire);
        }

        /**
         * @brief 封止并关闭 H2 stream、wire writer 与加密载体。
         * @return 成功表示控制命令已接管；失败返回首个真实错误。
         */
        [[nodiscard]] auto Close()
            -> Prism::IoCarrier::ControlResult;

        /**
         * @brief 可重复取消 Transport 与加密载体操作。
         * @return 成功表示取消命令已接管，不表示底层已关闭。
         */
        [[nodiscard]] auto Cancel()
            -> Prism::IoCarrier::ControlResult;

        /**
         * @brief 重试关闭并等待驱动、写入器和加密承载的活动排空。
         * @return 等待排空尝试结束；返回首个失败或成功。
         * @details 是否退休由 IsRetired 单独确认。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 非阻塞请求在原执行器调度一次退休重试。 */
        auto RequestRetirement()
            -> void override;

        /**
         * @brief 查询原执行器是否无法接收退休重试。
         * @return 回收执行器不存在或不可投递时返回 true。
         */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override
        {
            return !Reclaimer_ || !Reclaimer_->CanDispatch();
        }

        /**
         * @brief 提交 H2 CONNECT 的 END_STREAM。
         * @param Handler 接收半关闭结果的完成回调。
         * @details 保留反向读取能力。
         */
        auto WriteShutdown(Prism::IoCarrier::Completion Handler)
            -> void;

    private:
        /**
         * @brief 记录控制命令的真实失败。
         * @param Result 控制命令结果；本地关闭取消被过滤。
         */
        auto RecordControlFailure(const Prism::IoCarrier::ControlResult& Result) noexcept
            -> void;

        /**
         * @brief 等待 Transport 活动和关闭状态满足退休条件。
         * @return 载体为空或活动已退休且载体已关闭时返回 true，否则返回 false。
         */
        [[nodiscard]] auto DrainTransport()
            -> Net::awaitable<bool>;

        /**
         * @brief 等待 wire 写泵真实退栈。
         * @return 写泵为空或已发布退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto DrainWire()
            -> Net::awaitable<bool>;

        /**
         * @brief 等待 Encrypted 活动和关闭状态满足退休条件。
         * @return 载体为空或活动已退休且载体已关闭时返回 true，否则返回 false。
         */
        [[nodiscard]] auto DrainEncrypted()
            -> Net::awaitable<bool>;

        friend class Prism::Trusttunnel::AuthenticatedTransport;

        /** @brief 释放物理层与 generation pin；仅在所有层都确认 IsRetired 后调用。 */
        auto Retire() noexcept
            -> void;

        /**
         * @brief 执行一次与并发调用串行的完整退休尝试。
         * @return 退休成功时返回成功；否则返回排空或阻塞错误。
         */
        [[nodiscard]] auto RetryOnExecutor()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 幂等启动后台退休重试。 */
        auto StartRetry() noexcept
            -> void;

        /** @brief 保存本 carrier 在关闭存储中的槽位。 */
        std::shared_ptr<Prism::Executor::CloseStore> Storage_;
        /** @brief 在原 strand 执行 Drain 重试的回收器。 */
        std::shared_ptr<Prism::Executor::ExecReaper> Reclaimer_;
        /** @brief 是否已有后台退休重试在途。 */
        std::atomic<bool> RetryScheduled_{false};
    };

} // namespace Prism::Trusttunnel::Detail
