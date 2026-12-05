/** @file Ss2022Gateway.hpp @brief SS2022 raw UDP peer、账户租约、在途 I/O 及真实 drain owner。 */
#pragma once
#include <Prism/Contract/Ingress/Datagram/Raw.hpp>
#include <Prism/Foundation/Utility/FlowSink.hpp>
#include <Prism/Protocols/Shadowsocks2022/GateState.hpp>
#include <Prism/Protocols/Shadowsocks2022/Prepared.hpp>
#include <Prism/Protocols/Shadowsocks2022/RespCodec.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/udp.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace Prism::Shadowsocks2022
{
    /**
     * @brief 为指定代次和账户创建流量观察。
     * @param Traffic 调用期间借用的可选流量 sink 句柄。
     * @param Generation 流量所属代次。
     * @param Account 流量所属账户。
     * @return 对应的流量观察对象。
     */
    [[nodiscard]] auto MakeTrafficObservation(const std::shared_ptr<Prism::Foundation::FlowSink>& Traffic,
                                              Prism::GenerationId Generation, Prism::AccountId Account)
        -> Prism::Foundation::TrafficObservation;

    /** @brief 管理 SS2022 UDP 关联和退休，不拥有公共监听 socket。 */
    class Ss2022Gateway final : public Prism::Contract::RawDatagramIngress,
                                public std::enable_shared_from_this<Ss2022Gateway>
    {
    public:
        /**
         * @brief 使用已准备的凭据和服务创建网关。
         * @param Value 共享持有的准备结果。
         */
        explicit Ss2022Gateway(std::shared_ptr<const Prepared> Value);

        /** @brief 销毁网关时通知状态 owner 释放并请求关闭。 */
        ~Ss2022Gateway() override;

        /**
         * @brief 同步验证数据报是否匹配网关。
         * @param Packet 借用的数据报，不保存输入。
         * @return 验证通过返回 true；网关封止或解析失败时返回 false。
         * @note 此检查不申请账户配额或速率租约。
         */
        [[nodiscard]] auto Matches(Prism::Contract::DatagramView Packet) const
            -> bool override;

        /**
         * @brief 按凭据和会话标识查找现有关联。
         * @param Packet 同步借用的数据报。
         * @return 路由快照中存在匹配项时返回 true，否则返回 false。
         * @note 这里只解密分离头；完整数据报认证在后续处理时完成。
         */
        [[nodiscard]] auto MatchesExistingAssociation(Prism::Contract::DatagramView Packet) const
            -> bool override;

        /**
         * @brief 接管数据报前缀并投递到网关执行域。
         * @param[in,out] Packets 待接管的包；成功接管的前缀会被移出。
         * @return 已接管的包数；关闭或无法接纳时返回零或部分数量。
         * @note 后续认证失败或重放包不会触发出站。
         */
        [[nodiscard]] auto Consume(std::span<Prism::Contract::DatagramPacket> Packets)
            -> std::size_t override;

        /** @brief 任意线程封止，取消会话的 DNS、收发与等待，排空后释放账户与代次租约。 */
        auto Close() noexcept
            -> void override;

        /**
         * @brief 查询网关是否已物理退休。
         * @return 资源释放且屏障退栈时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

        /**
         * @brief 查询是否存在活动关联。
         * @return 路由快照非空或快照暂不可用时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasActiveAssociations() const noexcept
            -> bool override;

        /**
         * @brief 请求关闭并等待网关资源排空。
         * @return 等待排空尝试结束；成功无值，失败返回错误。
         * @note 执行域不可调度时返回 Blocked；物理退休另由 IsRetired 判断。
         */
        auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override;

    private:
        /** @brief 保存数据报解析结果与会话信息。 */
        struct Parsed final
        {
            /** @brief 成功认证报文使用的凭据材料。 */
            Prism::Protocols::CredPin Credential;
            /** @brief 解析出的数据报目标地址。 */
            Address Target;
            /** @brief 解析出的拥有型数据报载荷。 */
            std::vector<std::uint8_t> Payload;
            /** @brief 发送数据报的网络对端。 */
            boost::asio::ip::udp::endpoint Peer;
            /** @brief 客户端数据报会话标识。 */
            std::array<std::uint8_t, SessionIdLen> Session{};
            /** @brief 认证数据报的包标识。 */
            std::uint64_t PacketId{0};
        };

        /**
         * @brief 完整解析一包 UDP 数据报。
         * @param Payload 密文数据报
         * @param ReuseSession 是否在 gateway strand 按凭据和会话查找 AEAD
         * @param DerivedSubkey 可选输出：未走复用路径时回写逐包派生的子密钥，供调用方建立缓存
         * @return 认证客户端报文时返回解析结果；准备材料缺失或解析失败时为空。
         */
        [[nodiscard]] auto Parse(std::span<const std::byte> Payload, bool ReuseSession = false,
                                 std::vector<std::uint8_t>* DerivedSubkey = nullptr) const
            -> std::optional<Parsed>;

        /**
         * @brief 使用 64 包窗口检查并登记包标识。
         * @param[in,out] Window 关联的重放窗口。
         * @param Id 待检查的包标识。
         * @return 新最大标识或窗口内尚未出现的标识返回 true，否则返回 false。
         */
        [[nodiscard]] static auto AcceptId(GateState::ReplayWindow& Window, std::uint64_t Id)
            -> bool;

        /**
         * @brief 按凭据和会话标识复用或创建关联。
         * @param Packet 调用期间借用的已认证数据报。
         * @param GenerationUse 创建新关联时移交的代次使用租约。
         * @return 成功返回关联；容量、重放或创建失败时为空。
         */
        [[nodiscard]] auto Admit(const Parsed& Packet, Prism::Foundation::GenerationUseLease GenerationUse)
            -> std::shared_ptr<GateState::Session>;

        /**
         * @brief 为新数据报关联申请活动、账户租约和出站链路。
         * @param Packet 调用期间借用的已认证数据报。
         * @param GenerationUse 移交给关联的代次使用租约。
         * @return 成功返回关联，准入或资源创建失败时为空。
         */
        [[nodiscard]] auto OpenSession(const Parsed& Packet,
                                       Prism::Foundation::GenerationUseLease GenerationUse)
            -> std::shared_ptr<GateState::Session>;

        /**
         * @brief 解析接管的数据报并尝试转发。
         * @param Admission 按值持有的报文及准入资源。
         */
        auto Start(GateState::PacketAdmission Admission)
            -> void;

        /**
         * @brief 排空网关活动并释放准备材料。
         * @param Self 按值持有至协程完成的网关。
         * @return 等待排空；成功无值，失败返回屏障错误。
         */
        static auto DrainOnStrand(std::shared_ptr<Ss2022Gateway> Self)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 按 wire key 查找构造期预建的分离头 AES 轮密钥缓存。
         * @param Key 同步借用的凭据密钥字节。
         * @return 命中时返回借用的缓存指针，未命中或密钥长度不符时为空；指针不超过本对象生命周期。
         * @details 缓存在构造时建立，此后只读。
         * @note Matches 边界线程和 strand 可并发查找。
         * @note 返回的缓存可能无效，使用前须检查 Valid。
         */
        [[nodiscard]] auto HeaderKeyFor(std::span<const std::uint8_t> Key) const
            -> const detail::SeparateAesKey*;
        /** @brief 按凭据预建的分离头解密轮密钥缓存。 */
        std::vector<std::pair<std::array<std::uint8_t, 16>, detail::SeparateAesKey>> HeaderDecryptKeys_;
        /** @brief 共享持有的网关关联与退休状态。 */
        std::shared_ptr<GateState> State_;
    };
} // namespace Prism::Shadowsocks2022
