/**
 * @file Exchange.hpp
 * @brief Trojan 协议拥有的包帧与 UDP 交换。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/Packet/Relay.hpp>
#include <Prism/Protocols/Proxy/Trojan/Session/Packet.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/udp.hpp>

#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Trojan
{
    using Udp = boost::asio::ip::udp;

    class DatagramSession;

    namespace Detail
    {
        /** @brief 将 Trojan UDP 帧适配到通用包中继。 */
        struct DatagramWire final
        {
            /** @brief 流量观察使用的 Trojan 协议名称。 */
            static constexpr std::string_view ProtocolName{"Trojan"};

            /**
             * @brief 禁止复制包载体适配器。
             * @param 1 不可复制的适配器。
             */
            DatagramWire(const DatagramWire&) = delete;

            /**
             * @brief 禁止复制赋值包载体适配器。
             * @param 1 不可复制的适配器。
             * @return 此赋值操作被禁用，不返回结果。
             */
            auto operator=(const DatagramWire&) -> DatagramWire& = delete;

            /**
             * @brief 移交包载体适配器。
             * @param 1 移出载体所有权的适配器。
             */
            DatagramWire(DatagramWire&&) noexcept = default;

            /**
             * @brief 禁止移动赋值包载体适配器。
             * @param 1 不可赋值的适配器。
             * @return 此赋值操作被禁用，不返回结果。
             */
            auto operator=(DatagramWire&&) -> DatagramWire& = delete;

            /**
             * @brief 在创建公共数据面前验证必需的 传输。
             * @return 有载体返回 Success，否则返回 InvalidArgument。
             */
            [[nodiscard]] auto Validate() const noexcept
                -> Prism::Fault::Code;

            /**
             * @brief 获取根 传输 固定的 I/O executor。
             * @return 载体执行器；调用前须保证载体非空。
             */
            [[nodiscard]] auto Executor() const
                -> Net::any_io_executor;

            /**
             * @brief 接收并解析一个包。
             * @param[out] Packet 接收目标和载荷，须保持有效至协程结束。
             * @return 等待读取和地址转换结束，失败时返回对应错误。
             */
            [[nodiscard]] auto Receive(Prism::Protocols::DatagramPacket& Packet)
                -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

            /**
             * @brief 构建并发送源地址和载荷。
             * @param Source 包源地址，须保持有效至协程结束。
             * @param Payload 借用的载荷，须保持有效且不变至协程结束。
             * @return 等待发送结束，失败时返回对应错误。
             */
            [[nodiscard]] auto Send(const Udp::endpoint& Source, std::span<const std::uint8_t> Payload)
                -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

            /**
             * @brief 快照根 Wire 与每个 NextLayer 的真实 Activity owner。
             * @return 载体链各层的活动共享句柄；调用前须保证载体非空。
             */
            [[nodiscard]] auto TransportActivities() const
                -> std::vector<std::shared_ptr<Prism::Contract::TransportAction>>;

            /**
             * @brief 请求取消载体操作。
             * @return 底层取消请求结果；调用前须保证载体非空。
             */
            [[nodiscard]] auto Cancel() const
                -> Prism::IoTransport::ControlResult;

            /**
             * @brief 请求关闭载体。
             * @return 底层关闭请求结果；调用前须保证载体非空。
             */
            [[nodiscard]] auto Close() const
                -> Prism::IoTransport::ControlResult;

        private:
            friend class ::Prism::Trojan::DatagramSession;

            /**
             * @brief 保存 Trojan 包载体。
             * @param Carrier 按值持有的载体。
             */
            explicit DatagramWire(std::shared_ptr<Prism::Trojan::Dgram<>> Carrier);

            /** @brief 共享持有的 Trojan 包载体。 */
            std::shared_ptr<Prism::Trojan::Dgram<>> Carrier_;
        };
    } // namespace Detail

    /** @brief 接管 Trojan UDP 传输，并在 pump 构造前验证非空。 */
    class DatagramSession final : public Prism::Protocols::DatagramRelay<Detail::DatagramWire>
    {
        using Relay = Prism::Protocols::DatagramRelay<Detail::DatagramWire>;

    public:
        using Options = Prism::Protocols::DatagramRelayOptions;

        /**
         * @brief 创建 Trojan UDP 会话。
         * @param Carrier 非空的包载体共享 owner。
         * @param OptionsValue 按值接收的包中继选项。
         * @return 成功返回会话；载体为空时返回 InvalidArgument。
         */
        [[nodiscard]] static auto Create(std::shared_ptr<Prism::Trojan::Dgram<>> Carrier,
            Options OptionsValue)
            -> std::expected<std::shared_ptr<DatagramSession>, Prism::Fault::Failure>;

    private:
        /**
         * @brief 以协议 wire 和配置创建包中继。
         * @param Wire 移交的协议包适配器。
         * @param OptionsValue 移交的包中继选项。
         */
        DatagramSession(Detail::DatagramWire Wire, Options OptionsValue);
    };
} // namespace Prism::Trojan
