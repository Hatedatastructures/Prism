/**
 * @file OwnerProbe.hpp
 * @brief QUIC 连接租约和协议关闭生命周期探针。
 */
#pragma once

#include <Prism/Contracts/Transport/QuicConnection.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Protocols/Transport/Quic/Lifecycle.hpp>
#include <Prism/Protocols/Transport/Quic/Quic.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/udp.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <span>
#include <stdexcept>
#include <utility>

namespace
{
    /** @brief 记录租约在延迟启动、等待完成和最终析构时的真实 owner 存续。 */
    struct LeaseObservation final
    {
        /** @brief RequestClose 被调用的次数。 */
        std::size_t CloseCalls{0};
        /** @brief Drain 协程执行体的调用次数。 */
        std::size_t DrainCalls{0};
        /** @brief 被观察 owner 是否已经析构。 */
        bool Destroyed{false};
    };

    /** @brief 记录租约对测试连接关闭、排空和析构的调用。 */
    class ObservedLeaseOwner final : public Prism::Contract::QuicConnectionOwner
    {
    public:
        /**
         * @brief 创建同时记录关闭和析构的测试 owner。
         * @param Observation 按值持有的共享观察状态；本对象后续会解引用。
         */
        explicit ObservedLeaseOwner(std::shared_ptr<LeaseObservation> Observation)
            : Observation_(std::move(Observation))
        {
        }

        /** @brief 标记共享观察状态中的 owner 已析构。 */
        ~ObservedLeaseOwner() override
        {
            Observation_->Destroyed = true;
        }

        /** @brief 测试 owner 的启动为空操作。 */
        auto Start()
            -> void override
        {
        }

        /**
         * @brief 拒绝提交任意入站数据包。
         * @param 1 本次调用期间借用的数据报内容。
         * @param 2 按值可稳定保存的远端 UDP 地址。
         * @return 所有输入均返回 false，不返回 true。
         */
        [[nodiscard]] auto ReceivePacket(std::span<const std::byte>, const boost::asio::ip::udp::endpoint&)
            -> bool override
        {
            return false;
        }

        /**
         * @brief 读取测试 owner 的握手与关闭状态。
         * @return 握手始终未就绪；关闭请求调用过时关闭为 true。
         */
        [[nodiscard]] auto State() const noexcept
            -> Prism::Contract::QuicConnectionState override
        {
            return {false, Observation_->CloseCalls != 0U};
        }

        /**
         * @brief 记录一次关闭请求并立即接受。
         * @return 始终返回成功。
         */
        [[nodiscard]] auto RequestClose() noexcept
            -> std::expected<void, Prism::Fault::Failure> override
        {
            ++Observation_->CloseCalls;
            return {};
        }

        /**
         * @brief 记录排空执行并立即完成。
         * @return 等待协程执行体后返回成功。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            ++Observation_->DrainCalls;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

    private:
        /** @brief 与测试共享的关闭、排空和析构观察状态。 */
        std::shared_ptr<LeaseObservation> Observation_;
    };

    /** @brief 模拟协议关闭抛异常并记录后续排空调用。 */
    class ThrowingProtocolLifecycle final : public Prism::Protocols::QuicLife
    {
    public:
        /**
         * @brief 创建并安装使用测试关闭行为的 QUIC 生命周期。
         * @param Input 按值移交的监听资源、请求和代次材料。
         */
        explicit ThrowingProtocolLifecycle(Prism::Protocols::QuicPrep Input)
            : Prism::Protocols::QuicLife(std::move(Input))
        {
            InstalledOptions_ = Options();
            Install(InstalledOptions_);
        }

        /**
         * @brief 借用已安装的原生服务端选项。
         * @return 本对象持有的只读选项引用，有效期不超过本对象。
         */
        [[nodiscard]] auto InstalledOptions() const noexcept
            -> const Prism::Quic::ServerOptions&
        {
            return InstalledOptions_;
        }

        /**
         * @brief 获取关闭控制执行器。
         * @return 基类关闭控制执行器的副本。
         */
        [[nodiscard]] auto ControlExecutor()
            -> boost::asio::any_io_executor
        {
            return Executor();
        }

        /**
         * @brief 获取原生协议执行器。
         * @return 基类协议执行器的副本。
         */
        [[nodiscard]] auto NativeExecutor()
            -> boost::asio::any_io_executor
        {
            return ProtocolExecutor();
        }

        /** @brief CloseProtocol 被调用的次数。 */
        std::size_t CloseCalls{0};
        /** @brief DrainProtocol 协程执行体的调用次数。 */
        std::size_t DrainCalls{0};

    protected:
        /**
         * @brief 记录关闭调用并抛出固定测试异常。
         * @throws std::runtime_error 每次调用均抛出。
         */
        auto CloseProtocol()
            -> void override
        {
            ++CloseCalls;
            throw std::runtime_error("protocol close fixture failure");
        }

        /**
         * @brief 记录排空执行并立即完成。
         * @return 等待协程执行体后返回成功。
         */
        [[nodiscard]] auto DrainProtocol()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            ++DrainCalls;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

    private:
        /** @brief 创建时安装并保留的原生服务端选项副本。 */
        Prism::Quic::ServerOptions InstalledOptions_{};
    };
} // namespace
