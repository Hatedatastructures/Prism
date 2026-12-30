/**
 * @file CapabilitySet.hpp
 * @brief 内建能力及其依赖闭包。
 */
#pragma once

#include <cstdint>
#include <initializer_list>

namespace Prism::Composition::Builtin
{

    /** @brief Builtin 可以声明或要求的能力位。 */
    enum class Capability : std::uint64_t
    {
        /** @brief 不声明能力。 */
        None = 0,
        /** @brief 核心能力。 */
        Core = std::uint64_t{1} << 0,
        /** @brief 请求处理能力。 */
        Request = std::uint64_t{1} << 1,
        /** @brief 内存资源能力。 */
        Memory = std::uint64_t{1} << 2,
        /** @brief 执行器能力。 */
        Executor = std::uint64_t{1} << 3,
        /** @brief 取消能力。 */
        Cancellation = std::uint64_t{1} << 4,
        /** @brief 传输能力。 */
        Transport = std::uint64_t{1} << 5,
        /** @brief 字节流能力。 */
        Stream = std::uint64_t{1} << 6,
        /** @brief 包能力。 */
        Datagram = std::uint64_t{1} << 7,
        /** @brief TLS 能力。 */
        Tls = std::uint64_t{1} << 8,
        /** @brief 多路复用能力。 */
        Multiplex = std::uint64_t{1} << 9,
        /** @brief 入站能力。 */
        Inbound = std::uint64_t{1} << 10,
        /** @brief 出站能力。 */
        Outbound = std::uint64_t{1} << 11,
        /** @brief 状态观测能力。 */
        Observability = std::uint64_t{1} << 12,
        /** @brief 会话能力。 */
        Session = std::uint64_t{1} << 13,
        /** @brief QUIC 能力。 */
        Quic = std::uint64_t{1} << 14,
        /** @brief ALPN 能力。 */
        Alpn = std::uint64_t{1} << 15,
        /** @brief DNS 能力。 */
        Dns = std::uint64_t{1} << 16,
        /** @brief 路由能力。 */
        Route = std::uint64_t{1} << 17,
        /** @brief 拨号能力。 */
        Dial = std::uint64_t{1} << 18,
        /** @brief 入口能力。 */
        Front = std::uint64_t{1} << 19,
        /** @brief 操作处理能力。 */
        Operation = std::uint64_t{1} << 20,

        /** @brief Transport 的别名。 */
        Network = Transport,
        /** @brief Stream 的别名。 */
        Tcp = Stream,
        /** @brief Datagram 的别名。 */
        Udp = Datagram,
        /** @brief Multiplex 的别名。 */
        Mux = Multiplex,
        /** @brief Observability 的别名。 */
        Metrics = Observability,
    };

    /** @brief 维护显式能力及其依赖闭包的值集合。 */
    class CapabilitySet final
    {
    public:
        /** @brief 创建空能力集合。 */
        constexpr CapabilitySet() noexcept = default;

        /**
         * @brief 创建包含指定能力及其依赖的集合。
         * @param Value 显式声明的能力。
         */
        constexpr explicit CapabilitySet(const Capability Value) noexcept
        {
            Add(Value);
        }

        /**
         * @brief 创建包含指定能力及其依赖的集合。
         * @param Values 显式声明的能力列表。
         */
        constexpr CapabilitySet(const std::initializer_list<Capability> Values) noexcept
        {
            for (const auto Value : Values)
            {
                Add(Value);
            }
        }

        /**
         * @brief 添加显式能力并补齐依赖闭包。
         * @param Value 要添加的能力；None 不改变集合。
         * @return 当前集合的引用。
         */
        constexpr auto Add(const Capability Value) noexcept
            -> CapabilitySet&
        {
            if (Value == Capability::None)
            {
                return *this;
            }

            DeclaredMask_ |= MaskOf(Value);
            Mask_ = ClosureMask(Mask_ | MaskOf(Value));
            return *this;
        }

        /**
         * @brief 查询生效能力是否包含指定能力。
         * @param Value 要查询的能力。
         * @return 包含时返回 true，否则返回 false；None 始终返回 true。
         */
        [[nodiscard]] constexpr auto Contains(const Capability Value) const noexcept
            -> bool
        {
            return (Mask_ & MaskOf(Value)) == MaskOf(Value);
        }

        /**
         * @brief 查询生效能力是否覆盖所需集合。
         * @param Required 所需能力集合。
         * @return 全部覆盖时返回 true，否则返回 false。
         */
        [[nodiscard]] constexpr auto Includes(const CapabilitySet Required) const noexcept
            -> bool
        {
            return (Mask_ & Required.Mask_) == Required.Mask_;
        }

        /**
         * @brief 计算所需集合中尚未具备的能力。
         * @param Required 所需能力集合。
         * @return 缺失的生效能力位；结果不记录显式声明位。
         */
        [[nodiscard]] constexpr auto Missing(const CapabilitySet Required) const noexcept
            -> CapabilitySet
        {
            CapabilitySet Result;
            Result.Mask_ = Required.Mask_ & ~Mask_;
            return Result;
        }

        /**
         * @brief 查询生效能力集合是否为空。
         * @return 没有生效能力时返回 true，否则返回 false。
         */
        [[nodiscard]] constexpr auto Empty() const noexcept
            -> bool
        {
            return Mask_ == 0;
        }

        /**
         * @brief 获取包含依赖闭包的生效能力位。
         * @return 生效能力的位掩码。
         */
        [[nodiscard]] constexpr auto Mask() const noexcept
            -> std::uint64_t
        {
            return Mask_;
        }

        /**
         * @brief 获取显式声明的能力位。
         * @return 不包含依赖闭包补齐能力的位掩码。
         */
        [[nodiscard]] constexpr auto DeclaredMask() const noexcept
            -> std::uint64_t
        {
            return DeclaredMask_;
        }

        /**
         * @brief 检查能力是否被直接声明。
         * @param Value 要查询的能力。
         * @return 已直接声明返回 true，否则返回 false；None 始终返回 true。
         */
        [[nodiscard]] constexpr auto Declares(const Capability Value) const noexcept
            -> bool
        {
            const auto RequiredMask = MaskOf(Value);
            return (DeclaredMask_ & RequiredMask) == RequiredMask;
        }

        /**
         * @brief 比较两个集合的生效能力。
         * @param Left 左侧集合。
         * @param Right 右侧集合。
         * @return 生效能力位相同时返回 true，否则返回 false。
         * @details 不比较显式声明位。
         */
        friend constexpr auto operator==(const CapabilitySet& Left, const CapabilitySet& Right) noexcept
            -> bool
        {
            return Left.Mask_ == Right.Mask_;
        }

        /**
         * @brief 合并两个能力集合。
         * @param Left 左侧集合。
         * @param Right 右侧集合。
         * @return 合并显式能力并补齐依赖后的新集合。
         */
        friend constexpr auto operator|(CapabilitySet Left, const CapabilitySet Right) noexcept
            -> CapabilitySet
        {
            return FromMasks(Left.DeclaredMask_ | Right.DeclaredMask_, Left.Mask_ | Right.Mask_);
        }

        /**
         * @brief 将能力合并到左侧集合。
         * @param[in,out] Left 被更新的集合。
         * @param Right 要合并的集合。
         * @return 更新后的左侧集合引用。
         */
        friend constexpr auto operator|=(CapabilitySet& Left, const CapabilitySet Right) noexcept
            -> CapabilitySet&
        {
            Left.DeclaredMask_ |= Right.DeclaredMask_;
            Left.Mask_ = ClosureMask(Left.Mask_ | Right.Mask_);
            return Left;
        }

    private:
        /**
         * @brief 提取单个能力的位掩码。
         * @param Value 要转换的能力值。
         * @return 能力枚举对应的无符号位掩码。
         */
        static constexpr auto MaskOf(const Capability Value) noexcept
            -> std::uint64_t
        {
            return static_cast<std::uint64_t>(Value);
        }

        /**
         * @brief 迭代补齐能力掩码的依赖直至稳定。
         * @param MaskValue 初始生效能力位。
         * @return 包含传递依赖的生效能力位。
         */
        static constexpr auto ClosureMask(std::uint64_t MaskValue) noexcept
            -> std::uint64_t
        {
            const auto TransportMask = MaskOf(Capability::Transport);
            const auto StreamMask = MaskOf(Capability::Stream);
            const auto DatagramMask = MaskOf(Capability::Datagram);
            const auto TlsMask = MaskOf(Capability::Tls);
            const auto MultiplexMask = MaskOf(Capability::Multiplex);
            const auto QuicMask = MaskOf(Capability::Quic);
            const auto AlpnMask = MaskOf(Capability::Alpn);
            const auto DialMask = MaskOf(Capability::Dial);
            const auto FrontMask = MaskOf(Capability::Front);
            const auto OperationMask = MaskOf(Capability::Operation);
            const auto DirectionMask = MaskOf(Capability::Inbound) | MaskOf(Capability::Outbound);
            const auto SessionMask = MaskOf(Capability::Session);

            for (;;)
            {
                const auto Previous = MaskValue;
                if ((MaskValue & (StreamMask | DatagramMask | DirectionMask)) != 0)
                {
                    MaskValue |= TransportMask;
                }
                if ((MaskValue & (TlsMask | MultiplexMask)) != 0)
                {
                    MaskValue |= StreamMask;
                }
                if ((MaskValue & QuicMask) != 0)
                {
                    MaskValue |= TransportMask | StreamMask | DatagramMask | TlsMask;
                }
                if ((MaskValue & AlpnMask) != 0)
                {
                    MaskValue |= TlsMask | StreamMask | TransportMask;
                }
                if ((MaskValue & DialMask) != 0)
                {
                    MaskValue |= TransportMask | MaskOf(Capability::Dns) | MaskOf(Capability::Route);
                }
                if ((MaskValue & FrontMask) != 0)
                {
                    MaskValue |= TransportMask | StreamMask | DatagramMask | MaskOf(Capability::Executor) |
                        MaskOf(Capability::Cancellation);
                }
                if ((MaskValue & OperationMask) != 0)
                {
                    MaskValue |= MaskOf(Capability::Executor) | MaskOf(Capability::Cancellation);
                }
                if ((MaskValue & SessionMask) != 0)
                {
                    MaskValue |= MaskOf(Capability::Memory) | MaskOf(Capability::Executor) |
                        MaskOf(Capability::Cancellation);
                }
                if (MaskValue == Previous)
                {
                    return MaskValue;
                }
            }
        }

        /**
         * @brief 从声明位和生效位构造能力集合。
         * @param DeclaredMask 显式声明的能力位。
         * @param EffectiveMask 待补齐依赖的生效能力位。
         * @return 保存声明位和依赖闭包的能力集合。
         */
        static constexpr auto FromMasks(const std::uint64_t DeclaredMask,
            const std::uint64_t EffectiveMask) noexcept
            -> CapabilitySet
        {
            CapabilitySet Result;
            Result.DeclaredMask_ = DeclaredMask;
            Result.Mask_ = ClosureMask(EffectiveMask);
            return Result;
        }

        /** @brief 包含依赖闭包的生效能力位。 */
        std::uint64_t Mask_{0};
        /** @brief 显式声明的能力位。 */
        std::uint64_t DeclaredMask_{0};
    };

} // namespace Prism::Composition::Builtin
