/**
 * @file Common.hpp
 * @brief 仅供实验测试的 QUIC 连接表与分发骨架。
 * @details 数据流按连接绑定的协议分发。
 * @note 此实验骨架不属于生产 target 或真实 Native QUIC 启动链。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>

#include <Prism/Foundation/Error.hpp>

namespace Prism::Experiments::Quic
{

    /** @brief 表示绑定到 QUIC 连接的上层协议。 */
    enum class ConnectionProtocol : std::uint8_t
    {
        /** @brief 尚未绑定协议。 */
        Unknown,
        /** @brief 绑定 H3 协议。 */
        H3,
        /** @brief 绑定 TUIC 协议。 */
        Tuic,
    };

    /**
     * @brief 表示连接的数据面生命周期。
     * @details 排空状态拒绝新数据流。
     */
    enum class ConnectionLifecycle : std::uint8_t
    {
        /** @brief 连接可接受新的分发。 */
        Active,
        /** @brief 连接已停止接受新的分发。 */
        Draining,
    };

    /** @brief 保存连接绑定、分发计数和生命周期。 */
    struct ConnectionState
    {
        /** @brief 连接绑定的协议。 */
        ConnectionProtocol Type{ConnectionProtocol::Unknown};
        /** @brief 连接绑定的 ALPN 副本。 */
        std::string Alpn;
        /** @brief 最近记录的数据源标识。 */
        std::uint64_t PeerSource{0};
        /** @brief 当前连接记录的已分发数据流数。 */
        std::uint64_t StreamCount{0};
        /** @brief 当前连接生命周期。 */
        ConnectionLifecycle Lifecycle{ConnectionLifecycle::Active};
    };

    /** @brief 保存一次连接登记使用的协议、ALPN 和来源。 */
    struct ConnectionBinding
    {
        /** @brief 连接级协议。 */
        ConnectionProtocol Protocol{ConnectionProtocol::Unknown};
        /** @brief 借用的 ALPN；登记时复制到连接状态。 */
        std::string_view Alpn{};
        /** @brief 对端来源标识。 */
        std::uint64_t PeerSource{0};
    };

    /**
     * @brief 管理实验连接表并按绑定协议调用分发钩子。
     * @details 默认钩子不执行操作。
     * @note 此类型非线程安全，调用方须串行访问。
     */
    class GatewayCommon
    {
    public:
        /** @brief 实验连接表使用的连接键类型。 */
        using ConnKey = std::uint64_t;

        /** @brief 销毁实验网关。 */
        virtual ~GatewayCommon() = default;

        /** @brief 创建空的实验连接表。 */
        GatewayCommon() = default;

        /**
         * @brief 禁止复制实验网关。
         * @param 1 禁止复制的网关。
         */
        GatewayCommon(const GatewayCommon&) = delete;

        /**
         * @brief 禁止复制赋值实验网关。
         * @param 1 禁止赋值的网关。
         * @return 此操作已删除，不会返回。
         */
        auto operator=(const GatewayCommon&)
            -> GatewayCommon& = delete;

        /**
         * @brief 按给定绑定登记新连接。
         * @param Key 连接键。
         * @param Binding 要复制到连接状态的绑定信息。
         * @return 成功新增时返回 true，连接键已存在时返回 false。
         */
        [[nodiscard]] auto RegisterConnection(ConnKey Key, ConnectionBinding Binding)
            -> bool
        {
            ConnectionState State;
            State.Type = Binding.Protocol;
            State.Alpn = Binding.Alpn;
            State.PeerSource = Binding.PeerSource;
            const auto Inserted = Conns_.emplace(Key, std::move(State)).second;
            if (Inserted)
            {
                ConnectionGenerations_[Key] = NextConnectionGeneration_++;
            }
            return Inserted;
        }

        /**
         * @brief 以默认绑定登记新连接。
         * @param Key 连接键。
         * @return 成功新增时返回 true，连接键已存在时返回 false。
         */
        [[nodiscard]] auto RegisterConnection(ConnKey Key)
            -> bool
        {
            return RegisterConnection(Key, ConnectionBinding{});
        }

        /**
         * @brief 校验绑定信息并登记连接。
         * @param Key 非零连接键。
         * @param Binding 待登记的协议、ALPN 和来源。
         * @return 登记成功返回 None；无效键、协议或 ALPN 返回 BadMessage，
         *         来源为零返回 BadAddress，连接键已存在返回 ProtocolError。
         */
        [[nodiscard]] auto RegisterTypedConnection(ConnKey Key, ConnectionBinding Binding)
            -> Prism::Error
        {
            if (Key == 0 || Binding.Protocol == ConnectionProtocol::Unknown || Binding.Alpn.empty())
            {
                return Prism::Error::BadMessage;
            }
            if (Binding.PeerSource == 0)
            {
                return Prism::Error::BadAddress;
            }
            if (!RegisterConnection(Key, Binding))
            {
                return Prism::Error::ProtocolError;
            }
            return Prism::Error::None;
        }

        /**
         * @brief 移除指定连接及其代次。
         * @param Key 连接键。
         * @return 连接存在并被移除时返回 true，否则返回 false。
         */
        auto EraseConnection(ConnKey Key)
            -> bool
        {
            const auto Erased = Conns_.erase(Key) != 0;
            if (Erased)
            {
                ConnectionGenerations_.erase(Key);
            }
            return Erased;
        }

        /**
         * @brief 停止接受指定连接的新数据流。
         * @param Key 连接键。
         * @return 成功进入或已处于排空状态时返回 None；连接不存在时返回 NotOpen。
         */
        [[nodiscard]] auto BeginDrain(ConnKey Key)
            -> Prism::Error
        {
            auto* State = Lookup(Key);
            if (!State)
            {
                return Prism::Error::NotOpen;
            }
            State->Lifecycle = ConnectionLifecycle::Draining;
            return Prism::Error::None;
        }

        /**
         * @brief 查询连接是否已停止接收新数据流。
         * @param Key 连接键。
         * @return 连接处于排空状态时返回 true；不存在或未排空时返回 false。
         */
        [[nodiscard]] auto IsDraining(ConnKey Key) const noexcept
            -> bool
        {
            const auto* State = Lookup(Key);
            return State && State->Lifecycle == ConnectionLifecycle::Draining;
        }

        /**
         * @brief 查询连接状态
         * @param Key 连接键
         * @return 存在时返回借用的状态指针，否则返回 nullptr。
         * @note 删除该连接或销毁表后，返回指针失效。
         */
        [[nodiscard]] auto Lookup(ConnKey Key) noexcept
            -> ConnectionState*
        {
            const auto Iterator = Conns_.find(Key);
            if (Iterator == Conns_.end())
            {
                return nullptr;
            }
            return &Iterator->second;
        }

        /**
         * @brief 查询连接状态（只读）
         * @param Key 连接键
         * @return 存在时返回借用的只读状态指针，否则返回 nullptr。
         * @note 删除该连接或销毁表后，返回指针失效。
         */
        [[nodiscard]] auto Lookup(ConnKey Key) const noexcept
            -> const ConnectionState*
        {
            const auto Iterator = Conns_.find(Key);
            if (Iterator == Conns_.end())
            {
                return nullptr;
            }
            return &Iterator->second;
        }

        /**
         * @brief 查询连接表大小。
         * @return 表中的连接条目数，包括正在排空的连接。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t
        {
            return Conns_.size();
        }

        /**
         * @brief 按连接绑定分发新数据流。
         * @param Key 连接键。
         * @param FirstBytes 交给钩子的流数据前缀，不用于猜测协议。
         * @return 分发成功时返回 true，连接或协议不可用时返回 false。
         */
        auto Dispatch(ConnKey Key, std::span<const std::byte> FirstBytes)
            -> bool
        {
            return DispatchTyped(Key, FirstBytes) == Prism::Error::None;
        }

        /**
         * @brief 按连接绑定分发并返回结果。
         * @param Key 连接键。
         * @param FirstBytes 交给钩子的流数据前缀。
         * @return 分发成功返回 None，否则返回连接或协议错误。
         */
        [[nodiscard]] auto DispatchTyped(ConnKey Key, std::span<const std::byte> FirstBytes)
            -> Prism::Error
        {
            return DispatchBoundTyped(Key, FirstBytes);
        }

        /**
         * @brief 校验来源并按连接绑定分发数据流。
         * @param Key 连接键。
         * @param Source 非零数据源标识，可表示变更后的来源。
         * @param FirstBytes 交给钩子的流数据前缀。
         * @return 分发成功时返回 true，否则返回 false。
         */
        auto Dispatch(ConnKey Key, std::uint64_t Source, std::span<const std::byte> FirstBytes)
            -> bool
        {
            return DispatchTyped(Key, Source, FirstBytes) == Prism::Error::None;
        }

        /**
         * @brief 校验并记录来源，然后按连接绑定分发数据流。
         * @param Key 连接键。
         * @param Source 非零数据源标识。
         * @param FirstBytes 交给钩子的流数据前缀。
         * @return 分发成功返回 None，否则返回连接、来源或协议错误。
         */
        [[nodiscard]] auto DispatchTyped(ConnKey Key, std::uint64_t Source,
                                         std::span<const std::byte> FirstBytes)
            -> Prism::Error
        {
            auto* State = Lookup(Key);
            if (!State)
            {
                return Prism::Error::NotOpen;
            }
            if (State->Lifecycle != ConnectionLifecycle::Active)
            {
                return Prism::Error::Canceled;
            }
            if (Source == 0)
            {
                return Prism::Error::BadAddress;
            }
            State->PeerSource = Source;
            return DispatchBoundTyped(Key, FirstBytes);
        }

    protected:
        /**
         * @brief 按连接绑定分发数据流。
         * @param Key 连接键。
         * @param FirstBytes 交给钩子的流数据前缀。
         * @return 分发成功时返回 true，否则返回 false。
         */
        auto DispatchBound(ConnKey Key, std::span<const std::byte> FirstBytes)
            -> bool
        {
            return DispatchBoundTyped(Key, FirstBytes) == Prism::Error::None;
        }

        /**
         * @brief 按连接绑定调用对应的流分发钩子。
         * @param Key 连接键。
         * @param FirstBytes 交给钩子的流数据前缀。
         * @return 调用钩子后返回 None，否则返回连接或协议错误。
         */
        [[nodiscard]] auto DispatchBoundTyped(ConnKey Key, std::span<const std::byte> FirstBytes)
            -> Prism::Error
        {
            auto* State = Lookup(Key);
            if (!State)
            {
                return Prism::Error::NotOpen;
            }
            if (State->Lifecycle != ConnectionLifecycle::Active)
            {
                return Prism::Error::Canceled;
            }
            const auto GenerationIterator = ConnectionGenerations_.find(Key);
            if (GenerationIterator == ConnectionGenerations_.end())
            {
                return Prism::Error::ProtocolError;
            }
            const auto Protocol = State->Type;
            const auto Generation = GenerationIterator->second;
            switch (Protocol)
            {
            case ConnectionProtocol::H3:
                OnH3Stream(Key, FirstBytes);
                if (auto* CurrentState = LookupCurrent(Key, Protocol, Generation))
                {
                    ++CurrentState->StreamCount;
                }
                return Prism::Error::None;
            case ConnectionProtocol::Tuic:
                OnTuicStream(Key, FirstBytes);
                if (auto* CurrentState = LookupCurrent(Key, Protocol, Generation))
                {
                    ++CurrentState->StreamCount;
                }
                return Prism::Error::None;
            default:
                return Prism::Error::Unsupported;
            }
        }

        /**
         * @brief H3 流分发钩子，默认不执行操作。
         * @param Key 连接键。
         * @param FirstBytes 流数据前缀。
         */
        virtual auto OnH3Stream(ConnKey Key, std::span<const std::byte> FirstBytes)
            -> void
        {
            (void)Key;
            (void)FirstBytes;
        }

        /**
         * @brief TUIC 流分发钩子，默认不执行操作。
         * @param Key 连接键。
         * @param FirstBytes 流数据前缀。
         */
        virtual auto OnTuicStream(ConnKey Key, std::span<const std::byte> FirstBytes)
            -> void
        {
            (void)Key;
            (void)FirstBytes;
        }

    private:
        /**
         * @brief 查找仍具有指定协议和代次的连接。
         * @param Key 连接键。
         * @param Protocol 要匹配的连接协议。
         * @param Generation 要匹配的连接代次。
         * @return 匹配时返回借用的连接状态指针，否则返回 nullptr。
         * @note 删除该连接或销毁表后，返回指针失效。
         */
        [[nodiscard]] auto LookupCurrent(ConnKey Key, ConnectionProtocol Protocol,
                                         std::uint64_t Generation) noexcept
            -> ConnectionState*
        {
            const auto GenerationIterator = ConnectionGenerations_.find(Key);
            if (GenerationIterator == ConnectionGenerations_.end() ||
                GenerationIterator->second != Generation)
            {
                return nullptr;
            }
            auto* State = Lookup(Key);
            if (!State || State->Type != Protocol)
            {
                return nullptr;
            }
            return State;
        }

        /** @brief 下一个连接代次。 */
        std::uint64_t NextConnectionGeneration_{1};
        /** @brief 按连接键保存的连接代次。 */
        std::unordered_map<ConnKey, std::uint64_t> ConnectionGenerations_;
        /** @brief 按连接键保存的连接状态。 */
        std::unordered_map<ConnKey, ConnectionState> Conns_;
    };

} // namespace Prism::Quic
