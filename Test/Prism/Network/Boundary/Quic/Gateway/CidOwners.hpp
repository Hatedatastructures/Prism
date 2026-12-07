/** @file CidOwners.hpp @brief QUIC CID 注册测试的关闭和预算准入 owner。 */
#pragma once

#include <Prism/Contracts/Packet/Raw.hpp>
#include <Prism/Contracts/Transport/QuicConnection.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Packet/Classifier.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/udp.hpp>

#include <array>
#include <cstddef>
#include <expected>
#include <functional>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Udp = Net::ip::udp;

    /** @brief 按预设错误拒绝关闭并记录重试次数的连接替身。 */
    class RetryCloseOwner final : public Prism::Contract::QuicConnectionOwner
    {
    public:
        /**
         * @brief 创建按序拒绝关闭请求的连接替身。
         * @param Rejections 按值接收的逐次关闭失败。
         * @param HandshakeReady 初始握手状态。
         * @param Closed 初始关闭状态。
         */
        explicit RetryCloseOwner(std::vector<Prism::Fault::Failure> Rejections,
            const bool HandshakeReady = false, const bool Closed = false)
            : Rejections_(std::move(Rejections)), Closed_(Closed), HandshakeReady_(HandshakeReady)
        {
        }

        /** @brief 忽略启动请求。 */
        auto Start()
            -> void override
        {
        }

        /**
         * @brief 拒绝测试数据包。
         * @param 1 未使用的数据包字节。
         * @param 2 未使用的对端地址。
         * @return 始终返回 false。
         */
        [[nodiscard]] auto ReceivePacket(std::span<const std::byte>, const Udp::endpoint&)
            -> bool override
        {
            return false;
        }

        /**
         * @brief 读取测试连接状态。
         * @return 返回保存的握手和关闭标志。
         */
        [[nodiscard]] auto State() const noexcept
            -> Prism::Contract::QuicConnectionState override
        {
            return {HandshakeReady_, Closed_};
        }

        /**
         * @brief 记录关闭请求并按序返回预设错误。
         * @return 预设错误耗尽后标记关闭并成功，否则返回本次预设错误。
         */
        [[nodiscard]] auto RequestClose() noexcept
            -> std::expected<void, Prism::Fault::Failure> override
        {
            ++Attempts_;
            if (Attempts_ <= Rejections_.size())
            {
                return std::unexpected(Rejections_[Attempts_ - 1U]);
            }
            Closed_ = true;
            return {};
        }

        /**
         * @brief 立即结束测试排空。
         * @return 返回成功；不改变连接的关闭标志。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 读取关闭请求次数。
         * @return 已调用关闭请求的次数。
         */
        [[nodiscard]] auto Attempts() const noexcept
            -> std::size_t
        {
            return Attempts_;
        }

    private:
        /** @brief 依次用于拒绝关闭请求的错误。 */
        std::vector<Prism::Fault::Failure> Rejections_;
        /** @brief 关闭请求次数。 */
        std::size_t Attempts_{0};
        /** @brief 测试连接的关闭标志。 */
        bool Closed_{false};
        /** @brief 测试连接的握手就绪标志。 */
        bool HandshakeReady_{false};
    };

    /** @brief 持有代次租约并按预设错误模拟连接关闭和排空。 */
    class BudgetAdmissionOwner final : public Prism::Contract::QuicConnectionOwner
    {
    public:
        /**
         * @brief 创建持有代次租约的预算准入测试连接。
         * @param Rejections 按值接收的逐次关闭失败。
         * @param OnClosed 按值接收的关闭观察回调。
         * @param GenerationUse 按值接收的代次使用租约。
         */
        BudgetAdmissionOwner(std::vector<Prism::Fault::Failure> Rejections, std::function<void()> OnClosed,
            Prism::Contract::QuicConnectionGenerationLease GenerationUse)
            : Rejections_(std::move(Rejections)), OnClosed_(std::move(OnClosed)),
              GenerationUse_(std::move(GenerationUse))
        {
        }

        /** @brief 忽略启动请求。 */
        auto Start()
            -> void override
        {
        }

        /**
         * @brief 接受测试数据包。
         * @param 1 未使用的数据包字节。
         * @param 2 未使用的对端地址。
         * @return 始终返回 true。
         */
        [[nodiscard]] auto ReceivePacket(std::span<const std::byte>, const Udp::endpoint&)
            -> bool override
        {
            return true;
        }

        /**
         * @brief 读取测试连接状态。
         * @return 握手始终未就绪，关闭状态来自保存的标志。
         */
        [[nodiscard]] auto State() const noexcept
            -> Prism::Contract::QuicConnectionState override
        {
            return {false, Closed_};
        }

        /**
         * @brief 记录关闭请求并按序返回预设错误。
         * @return 预设错误耗尽后标记关闭并成功，否则返回本次预设错误。
         */
        [[nodiscard]] auto RequestClose() noexcept
            -> std::expected<void, Prism::Fault::Failure> override
        {
            ++Attempts_;
            if (Attempts_ <= Rejections_.size())
            {
                return std::unexpected(Rejections_[Attempts_ - 1U]);
            }
            Closed_ = true;
            return {};
        }

        /**
         * @brief 在关闭后通知观察者并释放代次租约。
         * @return 未关闭时返回 Blocked；已关闭时执行通知并返回成功。
         * @note 观察回调抛出的异常会向等待方传播。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            if (!Closed_)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            auto Observer = std::move(OnClosed_);
            if (Observer)
            {
                Observer();
            }
            GenerationUse_ = {};
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 读取关闭请求次数。
         * @return 已调用关闭请求的次数。
         */
        [[nodiscard]] auto Attempts() const noexcept
            -> std::size_t
        {
            return Attempts_;
        }

    private:
        /** @brief 依次用于拒绝关闭请求的错误。 */
        std::vector<Prism::Fault::Failure> Rejections_;
        /** @brief 排空时最多移出并调用一次的关闭观察回调。 */
        std::function<void()> OnClosed_;
        /** @brief 连接持有的代次使用租约。 */
        Prism::Contract::QuicConnectionGenerationLease GenerationUse_;
        /** @brief 关闭请求次数。 */
        std::size_t Attempts_{0};
        /** @brief 测试连接的关闭标志。 */
        bool Closed_{false};
    };

    /** @brief 构造预算准入测试的连接所有者并记录工厂调用。 */
    class BudgetAdmissionFactory final : public Prism::Contract::QuicConnectionFactory
    {
    public:
        /**
         * @brief 保存新建测试连接使用的关闭失败序列。
         * @param Rejections 按值接收的逐次关闭失败。
         */
        explicit BudgetAdmissionFactory(std::vector<Prism::Fault::Failure> Rejections)
            : Rejections_(std::move(Rejections))
        {
        }

        /**
         * @brief 创建预算准入测试连接并记录调用。
         * @param Request 按值接收的请求；接管其中的关闭回调和代次租约。
         * @return 返回持有新测试连接的租约；分配异常会传播。
         */
        [[nodiscard]] auto Create(Prism::Contract::QuicAcceptRequest Request)
            -> std::expected<Prism::Contract::QuicConnectionLease, Prism::Contract::ProviderFailure> override
        {
            ++Calls_;
            Owner_ = std::make_shared<BudgetAdmissionOwner>(Rejections_, std::move(Request.OnClosed),
                std::move(Request.GenerationUse));
            return std::expected<Prism::Contract::QuicConnectionLease, Prism::Contract::ProviderFailure>{
                std::in_place, Owner_};
        }

        /**
         * @brief 查询测试工厂的退休状态。
         * @return 始终返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return false;
        }

        /**
         * @brief 读取工厂创建调用次数。
         * @return 已进入创建入口的次数。
         */
        [[nodiscard]] auto Calls() const noexcept
            -> std::size_t
        {
            return Calls_;
        }

        /**
         * @brief 获取最近创建的测试连接。
         * @return 共享连接句柄；未创建或已释放时为空。
         */
        [[nodiscard]] auto Owner() const noexcept
            -> std::shared_ptr<BudgetAdmissionOwner>
        {
            return Owner_;
        }

        /** @brief 释放工厂保存的连接引用。 */
        auto ReleaseOwner() noexcept
            -> void
        {
            Owner_.reset();
        }

    private:
        /** @brief 复制到每个新连接的关闭失败序列。 */
        std::vector<Prism::Fault::Failure> Rejections_;
        /** @brief 工厂持有的最近一次创建的连接。 */
        std::shared_ptr<BudgetAdmissionOwner> Owner_;
        /** @brief 进入创建入口的次数。 */
        std::size_t Calls_{0};
    };

    [[nodiscard]] inline auto MakeTestQuicPacket(const std::array<std::byte, 4>& ConnectionId,
        const Udp::endpoint& Peer)
        -> Prism::Boundary::BoundaryPacket
    {
        Prism::Boundary::BoundaryPacket Packet;
        Packet.Peer = Peer;
        Packet.Payload = {std::byte{0xC0}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x01},
            std::byte{0x04}, ConnectionId[0], ConnectionId[1], ConnectionId[2], ConnectionId[3],
            std::byte{0x00}, std::byte{0x00}, std::byte{0x00}};
        const Prism::Boundary::DatagramClassifier Classifier;
        Packet.Classification = Classifier.Classify(Packet.Payload);
        return Packet;
    }

    [[nodiscard]] inline auto MakeTestQuicInitialPacket(const std::span<const std::byte> ConnectionId,
        const Udp::endpoint& Peer)
        -> Prism::Boundary::BoundaryPacket
    {
        Prism::Boundary::BoundaryPacket Packet;
        Packet.Peer = Peer;
        Packet.Payload = {std::byte{0xC0}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x01},
            static_cast<std::byte>(ConnectionId.size())};
        Packet.Payload.insert(Packet.Payload.end(), ConnectionId.begin(), ConnectionId.end());
        Packet.Payload.insert(Packet.Payload.end(), {std::byte{0x00}, std::byte{0x00}, std::byte{0x00}});
        const Prism::Boundary::DatagramClassifier Classifier;
        Packet.Classification = Classifier.Classify(Packet.Payload);
        return Packet;
    }

    [[nodiscard]] inline auto MakeTestQuicShortHeaderPacket(const std::span<const std::byte> ConnectionId,
        const Udp::endpoint& Peer, Prism::Boundary::DatagramClassifier& Classifier)
        -> Prism::Boundary::BoundaryPacket
    {
        Prism::Boundary::BoundaryPacket Packet;
        Packet.Peer = Peer;
        Packet.Payload = {std::byte{0x41}};
        Packet.Payload.insert(Packet.Payload.end(), ConnectionId.begin(), ConnectionId.end());
        Packet.Payload.push_back(std::byte{0xAA});
        Packet.Classification = Classifier.Classify(Packet.Payload);
        return Packet;
    }
} // namespace
