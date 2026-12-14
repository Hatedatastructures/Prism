/**
 * @file Config.hpp
 * @brief 识别控制、结果和载体清理契约。
 */

#pragma once

#include <Prism/Infra/Fault/Handling.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Runtime/Recognition/Profile/Profile.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/system/error_code.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <system_error>
#include <vector>

namespace Prism::Recognition
{

    namespace Net = boost::asio;

    /**
     * @enum RecognitionControlEvent
     * @brief 调用方拥有的异步识别停止事件。
     */
    enum class RecognitionControlEvent : std::uint8_t
    {
        /** @brief 调用方请求取消。 */
        Cancelled,
        /** @brief 识别截止时间已到。 */
        TimedOut,
    };

    struct RecognizeResult;

    /**
     * @struct RecognitionControl
     * @brief 调用方提供的取消与总截止时间控制。
     * @details 各候选共享同一有效截止时刻。
     * @note 设置 Wait 时还须提供 CancelTransport 并声明 WaitCancellationSafe。
     *       启用控制时，仅设置 Cancelled 且该次检查为 false 会返回不支持操作。
     *       回调捕获的借用状态须保持有效至识别等待结束。
     */
    struct RecognitionControl
    {
        /** @brief 识别总截止时刻使用的单调时钟。 */
        using Clock = std::chrono::steady_clock;
        /** @brief 请求取消载体操作的回调。 */
        using CancelFn = std::function<void()>;

        /** @brief 调用方指定的绝对截止时刻；最大值表示不设截止时刻。 */
        Clock::time_point Deadline{Clock::time_point::max()};
        /** @brief 查询调用方是否已取消；为空时视为未取消。 */
        std::function<bool()> Cancelled{};
        /** @brief 可选的轻量取消通知通道；提供时跳过每次竞速的额外协程与并发通道分配。 */
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> CancelChannel{};
        /** @brief 请求取消底层载体等待的回调。 */
        CancelFn CancelTransport{};
        /** @brief 声明取消钩子能使落败的竞速操作退出。 */
        bool WaitCancellationSafe{false};

        /**
         * @brief 查询调用方取消状态。
         * @return 已提供回调且回调返回真时为 true，否则为 false。
         */
        [[nodiscard]] auto IsCancelled() const
            -> bool
        {
            return Cancelled && Cancelled();
        }

        /**
         * @brief 查询总截止时刻是否已到。
         * @param Now 用于比较的单调时钟时刻。
         * @return 已设置截止时刻且 Now 不早于它时为 true，否则为 false。
         */
        [[nodiscard]] auto IsExpired(Clock::time_point Now = Clock::now()) const noexcept
            -> bool
        {
            return Deadline != Clock::time_point::max() && Now >= Deadline;
        }
    };

    /** @brief 控制竞速使用的取消配置与有效截止时刻。 */
    struct ControlRaceRequest
    {
        /** @brief 调用方取消与等待配置。 */
        RecognitionControl Control;
        /** @brief 此次竞速使用的绝对截止时刻。 */
        RecognitionControl::Clock::time_point Deadline{RecognitionControl::Clock::time_point::max()};
    };

    namespace detail
    {

        /**
         * @brief 操作和取消控制竞速后的结果。
         * @tparam T 在途操作的结果类型。
         */
        template <typename T>
        struct ControlRaceResult
        {
            /** @brief 操作结果；控制事件胜出时也可能包含等待退休后得到的值。 */
            T Value{};
            /** @brief 控制事件；仅在 Controlled 为 true 时使用。 */
            RecognitionControlEvent Event{RecognitionControlEvent::Cancelled};
            /** @brief 是否由控制事件结束竞速。 */
            bool Controlled{false};
        };

    } // namespace detail

    /**
     * @struct RecognizeResult
     * @brief 已编译 Profile 的候选、载体和取消结果。
     * @note 结果由接入阶段消费，协议工厂随后产生正式数据面。
     */
    struct RecognizeResult
    {
        /** @brief 识别到的协议类型。 */
        Prism::Contract::ProtocolType detected{Prism::Contract::ProtocolType::Unknown};
        /** @brief 交给调用方的载体 owner；非空时调用方负责最终关闭和排空，包括识别失败。 */
        SharedIoTransport transport;
        /** @brief 需要交给后续阶段的预读字节。 */
        std::vector<std::byte> preread;
        /** @brief 首字节是否已记录（免去热路径复制整个预读向量）。 */
        bool HasFirstByte{false};
        /** @brief 探测到的首个字节，用于诊断日志格式化。 */
        std::byte FirstByte{};
        /** @brief 识别出的 scheme。 */
        std::string scheme;
        /** @brief 是否接受候选且未标记污染。 */
        bool success{false};

        /** @brief 使用的识别模式。 */
        RecognitionMode Mode{RecognitionMode::Configured};
        /** @brief 识别终态。 */
        RecognitionStatus Status{RecognitionStatus::NoMatch};
        /** @brief 识别出的候选编号。 */
        CandidateId Candidate{InvalidCandidate};
        /** @brief 识别出的候选名称。 */
        std::string CandidateName;
        /** @brief 识别阶段的标准错误码。 */
        std::error_code Error{};
        /** @brief 连接是否已标记污染。 */
        bool Polluted{false};
        /** @brief 是否观察到取消。 */
        bool Cancelled{false};
        /** @brief 已探测的字节数。 */
        std::size_t ProbeBytes{0};
        /** @brief 已执行的密码学试探次数。 */
        std::uint16_t CryptoTrials{0};
        /** @brief 识别失败的领域分类。 */
        Prism::Fault::Code FaultCode{Prism::Fault::Code::Success};
        /** @brief 原样保留候选提交的标准错误类别和值，缺少原生原因时为空。 */
        std::error_code NativeError{};
        /** @brief 载体握手与协商元数据。 */
        CarrierMetadata Carrier{};
        /** @brief 认证准备阶段产生的类型化入站状态。 */
        std::shared_ptr<const Prism::Contract::PreparedIngress> PreparedState{};
    };

    /** @brief 状态更新所需的目标、识别状态和错误。 */
    struct ResultStatusRequest
    {
        /** @brief 接收更新的结果指针；调用状态更新前须非空且有效。 */
        RecognizeResult* Result{nullptr};
        /** @brief 待设置的识别状态。 */
        RecognitionStatus Status{RecognitionStatus::NoMatch};
        /** @brief 待保存的错误码。 */
        std::error_code Error{};
        /** @brief 是否将结果标记为污染。 */
        bool Polluted{false};
    };

} // namespace Prism::Recognition
