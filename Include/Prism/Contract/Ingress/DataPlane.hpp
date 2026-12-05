/**
 * @file DataPlane.hpp
 * @brief 会话根数据面契约
 * @details 根数据面通过 variant 区分协议类型。
 */
#pragma once

#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <expected>
#include <functional>
#include <Prism/Contract/Ingress/Datagram/DgramSess.hpp>
#include <Prism/Contract/Ingress/MuxSession.hpp>
#include <Prism/Contract/Ingress/Protocol.hpp>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>

#include <Prism/Account/Lease.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Fault/Handling.hpp>
#include <Prism/Foundation/Identifier/Id.hpp>
#include <Prism/Net/Target.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace Prism::Contract
{

    namespace Net = boost::asio;

    namespace Ingress
    {

        /**
         * @brief 负责根数据面之外的接入资源关闭和排空。
         * @details 排空结果与物理退休状态彼此独立。
         * @note Runtime 在根运行结束并释放数据面视图后排空该 owner。
         *       调用方须保活对象和原执行域，直至 IsRetired 确认退休。
         */
        class SessionRetirementOwner
        {
        public:
            /** @brief 释放接入资源退休接口。 */
            virtual ~SessionRetirementOwner() = default;

            /**
             * @brief 请求关闭并排空此会话的额外接入资源。
             * @return 等待排空尝试；成功无值，失败时返回原因。
             * @details 物理退休须另行查询。
             */
            [[nodiscard]] virtual auto Drain()
                -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> = 0;

            /**
             * @brief 查询资源是否已物理退休。
             * @return 已退休时为 true，否则为 false；结果独立于历史错误。
             */
            [[nodiscard]] virtual auto IsRetired() const noexcept
                -> bool = 0;
        };

    } // namespace Ingress

    /**
     * @brief 可靠、可半关闭的流数据面。
     * @details 中继负责双向转发与最终关闭。
     */
    struct StreamDataPlane final
    {
        /**
         * @brief 拨号成功后包装出站流。
         * @param 1 按值移交协议拨号得到的共享出站载体。
         * @return 包装后的共享出站载体；空值表示装饰失败。
         */
        using OutboundDecoratorFn = std::function<Prism::SharedIoCarrier(Prism::SharedIoCarrier)>;

        /** @brief 会话持有的入站载体。 */
        Prism::SharedIoCarrier Transport{};
        /** @brief 出站载体发布前调用的可选装饰器。 */
        OutboundDecoratorFn OutboundDecorator{};
        /** @brief 协议建议的单次中继读取上限，单位为字节；空值表示无限制。 */
        std::optional<std::size_t> RelayReadLimit{};

        /**
         * @brief 检查中继读取上限是否过小。
         * @return 非空且小于 2 字节时为 true，否则为 false。
         */
        [[nodiscard]] auto HasInvalidRelayReadLimit() const noexcept
            -> bool
        {
            return RelayReadLimit && *RelayReadLimit < 2U;
        }
    };

    /**
     * @brief 协议数据报数据面。
     * @details Session 负责协议会话的最终关闭。
     * @note Transport 保活控制载体；运行结束后仍须核验活动退休状态。
     */
    struct DatagramDataPlane final
    {
        /** @brief 握手后共享持有的控制载体。 */
        Prism::SharedIoCarrier Transport{};
        /** @brief 负责运行和关闭的数据报会话。 */
        std::shared_ptr<DgramSess> Session{};
    };

    /**
     * @brief 多路复用根的协议 owner 与传输句柄。
     * @details 根会话负责子流和根传输的退休。
     */
    struct MuxRootDataPlane final
    {
        /** @brief 共享持有的根传输载体。 */
        Prism::SharedIoCarrier Transport{};
        /** @brief 负责根会话运行和关闭的协议 owner。 */
        std::shared_ptr<MuxSession> Session{};
    };

    /** @brief 由类型区分的流、数据报或多路复用根数据面。 */
    using RootDataPlane = std::variant<StreamDataPlane, DatagramDataPlane, MuxRootDataPlane>;

    /**
     * @brief 协议握手结果及其根数据面。
     * @details 账户租约随对象移动到会话所有权边界。
     */
    struct ProtocolDataPlane final
    {
        /** @brief 创建默认的流数据面结果。 */
        ProtocolDataPlane() = default;

        /**
         * @brief 禁止复制数据面所有权。
         * @param 1 不能复制的数据面。
         */
        ProtocolDataPlane(const ProtocolDataPlane&) = delete;

        /**
         * @brief 禁止复制赋值数据面所有权。
         * @param 1 不能复制的数据面。
         * @return 此操作已禁用，不会返回。
         */
        auto operator=(const ProtocolDataPlane&)
            -> ProtocolDataPlane& = delete;

        /**
         * @brief 移交数据面及其所有权。
         * @param 1 移出资源的数据面。
         */
        ProtocolDataPlane(ProtocolDataPlane&&) noexcept = default;

        /**
         * @brief 通过移动赋值接管数据面及其所有权。
         * @param 1 移出资源的数据面。
         * @return 当前数据面。
         */
        auto operator=(ProtocolDataPlane&&) noexcept
            -> ProtocolDataPlane& = default;

        /** @brief 已识别的协议类型。 */
        ProtocolType Protocol{ProtocolType::Unknown};
        /** @brief 协议交付的根数据面。 */
        RootDataPlane Root{};
        /** @brief 握手期间额外资源的退休 owner。 */
        std::shared_ptr<Ingress::SessionRetirementOwner> AdmissionOwner{};
        /** @brief 协议请求的目标地址。 */
        Prism::Network::Target Target{};
        /** @brief 协议交付的身份文本。 */
        std::string Identity{};
        /** @brief 用于展示的身份文本。 */
        std::string DisplayIdentity{};
        /** @brief 值语义账户标识；不借用租约。 */
        Prism::AccountId AccountId{};
        /** @brief 随数据面移交的账户租约。 */
        Prism::Account::AccountLease AccountLease{};
        /** @brief 协议是否已完成认证。 */
        bool ProtocolAuthenticated{false};
        /** @brief 至多调用一次的协议回复；按值接收共享传输与失败事实，返回完整回复 I/O 失败。
         * @details 入站载体的执行域负责回复和取消。
         * @note Net 持有拨号首因并负责两端排空，回复不改变半关闭约定。
         */
        std::function<Net::awaitable<Prism::Fault::Failure>(Prism::SharedIoCarrier, Prism::Fault::Failure)>
            PostDial{};

        /**
         * @brief 查询根数据面是否为流。
         * @return 是流时为 true，否则为 false。
         */
        [[nodiscard]] auto IsStream() const noexcept
            -> bool
        {
            return std::holds_alternative<StreamDataPlane>(Root);
        }

        /**
         * @brief 查询根数据面是否为数据报。
         * @return 是数据报时为 true，否则为 false。
         */
        [[nodiscard]] auto IsDatagram() const noexcept
            -> bool
        {
            return std::holds_alternative<DatagramDataPlane>(Root);
        }

        /**
         * @brief 查询根数据面是否为多路复用根。
         * @return 是多路复用根时为 true，否则为 false。
         */
        [[nodiscard]] auto IsMux() const noexcept
            -> bool
        {
            return std::holds_alternative<MuxRootDataPlane>(Root);
        }

        /**
         * @brief 借用流数据面。
         * @return 类型匹配时返回指针，否则为空；根对象改变或销毁时指针可能失效。
         */
        [[nodiscard]] auto Stream() noexcept
            -> StreamDataPlane*
        {
            return std::get_if<StreamDataPlane>(&Root);
        }

        /**
         * @brief 借用只读流数据面。
         * @return 类型匹配时返回指针，否则为空；根对象改变或销毁时指针可能失效。
         */
        [[nodiscard]] auto Stream() const noexcept
            -> const StreamDataPlane*
        {
            return std::get_if<StreamDataPlane>(&Root);
        }

        /**
         * @brief 借用数据报数据面。
         * @return 类型匹配时返回指针，否则为空；根对象改变或销毁时指针可能失效。
         */
        [[nodiscard]] auto Datagram() noexcept
            -> DatagramDataPlane*
        {
            return std::get_if<DatagramDataPlane>(&Root);
        }

        /**
         * @brief 借用只读数据报数据面。
         * @return 类型匹配时返回指针，否则为空；根对象改变或销毁时指针可能失效。
         */
        [[nodiscard]] auto Datagram() const noexcept
            -> const DatagramDataPlane*
        {
            return std::get_if<DatagramDataPlane>(&Root);
        }

        /**
         * @brief 借用多路复用根数据面。
         * @return 类型匹配时返回指针，否则为空；根对象改变或销毁时指针可能失效。
         */
        [[nodiscard]] auto Mux() noexcept
            -> MuxRootDataPlane*
        {
            return std::get_if<MuxRootDataPlane>(&Root);
        }

        /**
         * @brief 借用只读多路复用根数据面。
         * @return 类型匹配时返回指针，否则为空；根对象改变或销毁时指针可能失效。
         */
        [[nodiscard]] auto Mux() const noexcept
            -> const MuxRootDataPlane*
        {
            return std::get_if<MuxRootDataPlane>(&Root);
        }

        /**
         * @brief 检查根数据面是否持有载体。
         * @return 持有时为 true，否则为 false。
         */
        [[nodiscard]] auto HasTransport() const noexcept
            -> bool
        {
            const auto* StreamValue = Stream();
            if (StreamValue)
            {
                return static_cast<bool>(StreamValue->Transport);
            }
            const auto* DatagramValue = Datagram();
            if (DatagramValue)
            {
                return static_cast<bool>(DatagramValue->Transport);
            }
            const auto* MuxValue = Mux();
            return MuxValue && static_cast<bool>(MuxValue->Transport);
        }

        /**
         * @brief 获取根数据面的载体。
         * @return 共享载体句柄；未持有时为空。
         */
        [[nodiscard]] auto Transport() const noexcept
            -> Prism::SharedIoCarrier
        {
            if (const auto* StreamValue = Stream())
            {
                return StreamValue->Transport;
            }
            if (const auto* DatagramValue = Datagram())
            {
                return DatagramValue->Transport;
            }
            if (const auto* MuxValue = Mux())
            {
                return MuxValue->Transport;
            }
            return {};
        }
    };

    /** @brief 接纳成功的数据面或拒绝原因。 */
    using AcceptOutcome = std::expected<ProtocolDataPlane, Prism::Fault::Failure>;

    /**
     * @brief 校验正式数据面的载体、账户租约和会话。
     * @param Plane 同步借用的数据面，不转移资源。
     * @return 载体缺失返回 IoError；账户标识与租约不一致返回 AuthFailed；
     *         流的读取上限有值且小于 2 字节返回 InvalidArgument；数据报或多路复用根缺少会话返回 NotSupported；
     *         其余情形返回成功的 Failure。
     * @details 此检查不关闭或释放资源。
     * @note 静态凭据允许没有账户；有账户标识时须与有效租约一致。
     */
    [[nodiscard]] inline auto Validate(const ProtocolDataPlane& Plane) noexcept
        -> Prism::Fault::Failure
    {
        if (!Plane.HasTransport())
        {
            return {Prism::Fault::Code::IoError};
        }
        else if (static_cast<bool>(Plane.AccountId) != static_cast<bool>(Plane.AccountLease))
        {
            return {Prism::Fault::Code::AuthFailed};
        }
        else if (Plane.AccountLease && Plane.AccountLease.AccountId() != Plane.AccountId)
        {
            return {Prism::Fault::Code::AuthFailed};
        }
        else if (Plane.IsStream())
        {
            if (Plane.Stream()->HasInvalidRelayReadLimit())
            {
                return {Prism::Fault::Code::InvalidArgument};
            }
        }
        else if (const auto* Datagram = Plane.Datagram(); Datagram && !Datagram->Session)
        {
            return {Prism::Fault::Code::NotSupported};
        }
        else if (const auto* Mux = Plane.Mux(); Mux && !Mux->Session)
        {
            return {Prism::Fault::Code::NotSupported};
        }
        return {};
    }

    /**
     * @brief 将协议私有 wire error 在唯一 ingress 边界显式转换为正式 Failure。
     * @param Error 协议状态机产生的 code；不携带也不伪造 Native cause。
     * @return 领域码保持 Fault 映射，Native 为空。
     */
    [[nodiscard]] inline auto FailureFromProtocolError(Prism::Error Error) noexcept
        -> Prism::Fault::Failure
    {
        return {Prism::Fault::ToCode(Prism::make_error_code(Error))};
    }

} // namespace Prism::Contract
