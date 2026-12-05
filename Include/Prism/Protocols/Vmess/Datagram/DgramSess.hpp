/** @file DgramSess.hpp @brief Vmess 协议拥有的数据报帧与 UDP 交换。 */
#pragma once
#include <Prism/Net/Target.hpp>
#include <Prism/Protocols/Vmess/Dgram.hpp>
#include <Prism/Protocols/Common/Datagram/DgramRelay.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <expected>
#include <vector>
#include <cstdint>
#include <memory>
#include <span>
#include <string_view>
#include <utility>

namespace Prism::Vmess
{
    using Udp = boost::asio::ip::udp;

    /** @brief 将 VMess 数据报载体适配到固定目标的中继。 */
    class DatagramWire final
    {
    public:
        /** @brief 流量观察使用的 VMess 协议名称。 */
        static constexpr std::string_view ProtocolName{"Vmess"};

        /**
         * @brief 禁止复制数据报载体适配器。
         * @param 1 不可复制的适配器。
         */
        DatagramWire(const DatagramWire&) = delete;

        /**
         * @brief 禁止复制赋值数据报载体适配器。
         * @param 1 不可复制的适配器。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(const DatagramWire&)
            -> DatagramWire& = delete;

        /**
         * @brief 移动转移 carrier；executor 快照仍留在源对象供 Pump 安全校验。
         * @param[in,out] Other 移出载体和目标的适配器。
         */
        DatagramWire(DatagramWire&& Other);

        /**
         * @brief 禁止移动赋值数据报载体适配器。
         * @param 1 不可赋值的适配器。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(DatagramWire&&)
            -> DatagramWire& = delete;

        /**
         * @brief 在进入 Relay/Pump 前拒绝空或已 Release 的 carrier；目标合法性留给 Run。
         * @param Carrier 必须非空且仍持有底层 stream；按值获取一份共享所有权。
         * @param FixedTarget 移交的固定目标；此处不检查其合法性。
         * @return 成功返回 wire；载体不可用时返回参数错误。
         * @note 如需在失败后继续使用 Carrier，请以左值传入；传入 std::move 会消费调用方引用。
         */
        [[nodiscard]] static auto Create(std::shared_ptr<Prism::Vmess::Dgram<>> Carrier,
                                         Prism::Network::Target FixedTarget)
            -> std::expected<DatagramWire, Prism::Fault::Failure>;

        /**
         * @brief 在 Run 前验证载体和固定目标。
         * @return 二者可用时返回 Success，否则返回 InvalidArgument。
         */
        [[nodiscard]] auto Validate() const noexcept
            -> Prism::Fault::Code;

        /**
         * @brief 获取创建时保存的 I/O 执行器。
         * @return 载体的执行器快照。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor;

        /**
         * @brief 从载体接收数据报并填入固定目标。
         * @param[out] Packet 借用的输出包，须保持有效至协程结束。
         * @return 等待接收结束；成功无值，失败返回载体错误。
         */
        [[nodiscard]] auto Receive(Prism::Protocols::DatagramPacket& Packet)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 编码并发送数据报载荷。
         * @param 1 中继传入的源端点；VMess 固定目标模式不使用该参数。
         * @param Payload 借用的载荷，须保持有效且不变至协程结束。
         * @return 等待发送结束；成功无值，失败返回载体错误。
         */
        [[nodiscard]] auto Send(const Udp::endpoint&, std::span<const std::uint8_t> Payload)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 快照载体链各层的活动句柄。
         * @return 各层共享活动句柄；没有载体时为空列表，某层缺失时该元素为空。
         */
        [[nodiscard]] auto CarrierActivities() const
            -> std::vector<std::shared_ptr<Prism::Contract::CarrAct>>;

        /**
         * @brief 请求取消载体操作。
         * @return 载体的取消结果；载体为空时返回参数错误。
         */
        [[nodiscard]] auto Cancel() const
            -> Prism::IoCarrier::ControlResult;

        /**
         * @brief 请求关闭载体。
         * @return 载体的关闭结果；载体为空时返回参数错误。
         */
        [[nodiscard]] auto Close() const
            -> Prism::IoCarrier::ControlResult;

    private:
        /**
         * @brief 保存载体、固定目标及执行器快照。
         * @param Carrier 按值持有的数据报载体。
         * @param FixedTarget 按值持有的固定目标。
         * @param Executor 创建时保存的 I/O 执行器。
         */
        DatagramWire(std::shared_ptr<Prism::Vmess::Dgram<>> Carrier, Prism::Network::Target FixedTarget,
                     Net::any_io_executor Executor);

        /** @brief 创建时保存的载体执行器快照。 */
        Net::any_io_executor Executor_;
        /** @brief 发往上游数据报使用的固定目标。 */
        Prism::Network::Target FixedTarget_;
        /** @brief 共享持有的 VMess 数据报载体。 */
        std::shared_ptr<Prism::Vmess::Dgram<>> Carrier_;
    };

    /** @brief 构造接管已认证载体；取消与最终关闭由本协议会话负责。 */
    class DgramSess final : public Prism::Protocols::DgramRelay<DatagramWire>
    {
        using Relay = Prism::Protocols::DgramRelay<DatagramWire>;

    public:
        using Options = Prism::Protocols::DatagramRelayOptions;

        /**
         * @brief 校验 carrier 并创建 Wire，目标检查和退休留在 Run 路径。
         * @param Carrier 必须非空且仍持有底层 stream；按值获取一份共享所有权。
         * @param FixedTarget 移交的固定目标；在 Run 路径校验。
         * @param OptionsValue 移交的数据报中继选项。
         * @return 成功返回共享会话；载体不可用时返回参数错误。
         * @note 如需在失败后继续使用 Carrier，请以左值传入；传入 std::move 会消费调用方引用。
         */
        [[nodiscard]] static auto Create(std::shared_ptr<Prism::Vmess::Dgram<>> Carrier,
                                         Prism::Network::Target FixedTarget, Options OptionsValue)
            -> std::expected<std::shared_ptr<DgramSess>, Prism::Fault::Failure>;

    private:
        /**
         * @brief 以协议 wire 和配置创建数据报中继。
         * @param Wire 移交的协议数据报适配器。
         * @param OptionsValue 移交的数据报中继选项。
         */
        DgramSess(DatagramWire Wire, Options OptionsValue);
    };
}
