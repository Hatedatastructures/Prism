/**
 * @file AssocWatch.hpp
 * @brief 持久关联测试的线程探针和工厂包装。
 */
#pragma once

#include <Prism/Contracts/Packet/Association.hpp>
#include <Prism/Network/Packet/AssociationFactory.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/udp.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <thread>
#include <utility>
#include <vector>

#include "../Session/UdpIo.hpp"

namespace
{
    /** @brief 记录关联操作线程和资源收尾次数。 */
    struct ThreadProbe final
    {
        /** @brief 关联操作应运行所在的线程。 */
        std::thread::id Expected;

        /** @brief 在非预期线程执行检查的次数。 */
        std::atomic<std::size_t> Wrong{0};
        /** @brief 已观察到的关闭调用次数。 */
        std::atomic<std::size_t> Closed{0};
        /** @brief 已观察到的排空调用次数。 */
        std::atomic<std::size_t> Drained{0};
        /** @brief 已观察到的包装关联析构次数。 */
        std::atomic<std::size_t> Destroyed{0};

        /** @brief 检查当前线程是否为预期线程。 */
        auto Check() noexcept
            -> void
        {
            if (std::this_thread::get_id() != Expected)
                Wrong.fetch_add(1, std::memory_order_relaxed);
        }
    };

    /** @brief 包装数据报关联并检查操作执行线程。 */
    class CheckedAssociation final : public Prism::Contract::DatagramAssoc
    {
    public:
        /**
         * @brief 创建检查底层关联调用线程的包装。
         * @param Inner 移交持有的底层关联。
         * @param Probe 记录线程和收尾次数的共享探针。
         */
        CheckedAssociation(std::unique_ptr<Prism::Contract::DatagramAssoc> Inner,
            std::shared_ptr<ThreadProbe> Probe)
            : Inner_(std::move(Inner)), Probe_(std::move(Probe))
        {
        }

        /** @brief 检查析构线程并记录包装关联销毁。 */
        ~CheckedAssociation() override
        {
            Probe_->Check();
            Probe_->Destroyed.fetch_add(1, std::memory_order_relaxed);
        }

        /**
         * @brief 查询底层关联的串行执行器。
         * @return 底层 executor 的副本。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Inner_->Executor();
        }

        /**
         * @brief 检查线程后立即尝试发送一个数据报。
         * @param Target 调用期间借用的目标 endpoint。
         * @param Payload 借用至返回的载荷视图。
         * @return 底层发送的字节数和失败值。
         */
        [[nodiscard]] auto TrySend(const Udp::endpoint& Target, std::span<const std::uint8_t> Payload)
            -> Prism::Contract::DatagramSendResult override
        {
            Probe_->Check();
            return Inner_->TrySend(Target, Payload);
        }

        /**
         * @brief 检查线程后向目标发送一个数据报。
         * @param Target 按值接管的目标 endpoint。
         * @param Payload 借用至操作真实完成的载荷。
         * @return 等待底层发送结束并返回字节数和失败值。
         */
        [[nodiscard]] auto Send(Udp::endpoint Target, std::span<const std::uint8_t> Payload)
            -> Net::awaitable<Prism::Contract::DatagramSendResult> override
        {
            Probe_->Check();
            return Inner_->Send(std::move(Target), Payload);
        }

        /**
         * @brief 检查线程后接收一个指定地址族的数据报。
         * @param Family 待接收的地址族。
         * @param Data 借用至操作完成的接收缓冲。
         * @return 等待底层接收结束并返回字节数、来源和失败值。
         */
        [[nodiscard]] auto Receive(Prism::Contract::DatagramAddressFamily Family,
            std::span<std::uint8_t> Data)
            -> Net::awaitable<Prism::Contract::DatagramReceiveResult> override
        {
            Probe_->Check();
            return Inner_->Receive(Family, Data);
        }

        /**
         * @brief 检查线程后接收拥有载荷副本的数据报。
         * @param Family 待接收的地址族。
         * @param Data 借用至操作完成的暂存缓冲。
         * @return 等待底层接收结束并返回拥有载荷、来源和失败值。
         */
        [[nodiscard]] auto ReceivePacket(Prism::Contract::DatagramAddressFamily Family,
            std::span<std::uint8_t> Data)
            -> Net::awaitable<Prism::Contract::DatagramPacketResult> override
        {
            Probe_->Check();
            return Inner_->ReceivePacket(Family, Data);
        }

        /**
         * @brief 检查线程、计数并请求底层关闭。
         * @return 底层关闭命令的结果；成功尚不表示已经排空。
         */
        [[nodiscard]] auto Close() noexcept
            -> std::expected<void, Prism::Fault::Failure> override
        {
            Probe_->Check();
            Probe_->Closed.fetch_add(1, std::memory_order_relaxed);
            return Inner_->Close();
        }

        /**
         * @brief 检查线程、计数并等待底层完成退休。
         * @return 底层预约全部退出时成功，否则返回关闭或排空错误。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            Probe_->Check();
            Probe_->Drained.fetch_add(1, std::memory_order_relaxed);
            return Inner_->Drain();
        }

    private:
        /** @brief 被包装检查的底层关联。 */
        std::unique_ptr<Prism::Contract::DatagramAssoc> Inner_;

        /** @brief 记录线程和收尾次数的共享探针。 */
        std::shared_ptr<ThreadProbe> Probe_;
    };

    /** @brief 创建并记录数据报关联的测试工厂。 */
    class RecordingFactory final : public Prism::Contract::DatagramAssociationFactory
    {
    public:
        /**
         * @brief 检查线程并创建经过探针包装的关联。
         * @param Executor 调用者保证串行的执行器。
         * @param Limits 按值接收的关联限额。
         * @return 成功时返回包装关联；底层创建失败时返回同一错误。
         */
        [[nodiscard]] auto Open(Net::any_io_executor Executor,
            Prism::Contract::DatagramAssociationLimits Limits)
            -> std::expected<std::unique_ptr<Prism::Contract::DatagramAssoc>, Prism::Fault::Failure> override
        {
            Probe->Check();
            Opened.push_back(Limits);
            Executors.push_back(Executor);
            auto Opened = Inner_.Open(std::move(Executor), Limits);
            if (!Opened)
                return std::unexpected(Opened.error());
            return std::unique_ptr<Prism::Contract::DatagramAssoc>(
                std::make_unique<CheckedAssociation>(std::move(*Opened), Probe));
        }

        /**
         * @brief 使用底层工厂解析数据报目标。
         * @param Target 按值接管的目标。
         * @return 等待解析结束并返回 endpoint 或解析错误。
         */
        [[nodiscard]] auto Resolve(Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Udp::endpoint, Prism::Fault::Failure>> override
        {
            return Inner_.Resolve(std::move(Target));
        }

        /** @brief 按调用顺序保存每次 Open 请求的限额。 */
        std::vector<Prism::Contract::DatagramAssociationLimits> Opened;

        /** @brief 按调用顺序保存每次 Open 收到的执行器。 */
        std::vector<Net::any_io_executor> Executors;

        /** @brief 供包装关联共享的线程与收尾探针。 */
        std::shared_ptr<ThreadProbe> Probe = std::make_shared<ThreadProbe>();

    private:
        /** @brief 实际创建和解析关联的底层工厂。 */
        Prism::Network::AssocFactory Inner_{nullptr};
    };
} // namespace
