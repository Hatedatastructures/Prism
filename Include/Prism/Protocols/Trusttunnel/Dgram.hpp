/**
 * @file Dgram.hpp
 * @brief TrustTunnel datagram 构造请求、窄 facade 和共享句柄。
 * @note 数据报传输只公开窄 facade。
 */
#pragma once

#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Memory/Container.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Protocols/Trusttunnel/Codec.hpp>
#include <Prism/Protocols/Trusttunnel/Transport/ForwardAct.hpp>
#include <Prism/Protocols/Trusttunnel/Types.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Trusttunnel
{
    /** @brief TrustTunnel 使用的 Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;

    /** @brief 保存创建 TrustTunnel datagram session 的按值输入。 */
    struct DgramRequest final
    {
        /** @brief 移交给数据报 facade 的底层传输共享所有权。 */
        SharedIoCarrier Upstream;
    };

    /**
     * @class Dgram
     * @brief TrustTunnel 数据报传输的公开窄 facade。
     * @details 调用者负责关闭并排空活动。
     */
    class Dgram final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 校验上游并创建数据报传输。
         * @param Request 按值接收的底层传输共享所有权。
         * @return 成功时返回共享 facade；上游为空时返回 InvalidArgument。
         */
        [[nodiscard]] static auto Create(DgramRequest Request)
            -> std::expected<std::shared_ptr<Dgram>, Prism::Fault::Failure>;

        /** @brief 销毁 facade 及其持有的私有状态。 */
        ~Dgram() override;

        /**
         * @brief 查询底层传输执行器。
         * @return 上游执行器副本；上游已释放或为空时返回空执行器。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override;

        /**
         * @brief 查询本层与上游组合的关闭回执。
         * @return 持有至 facade 销毁的组合活动共享句柄。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrAct> override;

        /**
         * @brief 查询关闭回执是否由外部持有者完成。
         * @return 当前实现固定返回 true。
         */
        [[nodiscard]] auto RequiresExternalCloseReceipt() const noexcept
            -> bool override;

        /**
         * @brief 查询 facade 表示的传输类别。
         * @return 当前实现固定返回 Type::Udp。
         */
        [[nodiscard]] auto TransportType() const noexcept
            -> Type override;

        /**
         * @brief 发送带目标主机和端口的 TrustTunnel 数据报。
         * @param Host 目标主机，借用至协程结束。
         * @param Port 目标端口。
         * @param Payload 数据报负载，借用至协程结束。
         * @return 全部编码字节写出时成功；参数、底层写入或短写冲突时返回错误。
         * @details 主机长度最多 255 字节。
         */
        [[nodiscard]] auto AsyncSendTo(std::string_view Host, std::uint16_t Port,
                                       std::span<const std::uint8_t> Payload)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 接收一个数据报并输出其来源与负载。
         * @param[out] Host 接收来源主机；借用至协程结束，失败时可能已修改。
         * @param[out] Port 接收来源端口；借用至协程结束，失败时可能已修改。
         * @param[out] Payload 接收负载；借用至协程结束，失败时可能已修改。
         * @return 等待接收结束；成功无值，失败返回错误。
         * @details 同次字节先交付，终态留待下次读取。
         */
        [[nodiscard]] auto AsyncReceiveFrom(std::string& Host, std::uint16_t& Port,
                                            std::vector<std::uint8_t>& Payload)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 优先交付粘滞终态或向上游提交读取。
         * @param[out] Buffer 借用的输出缓冲，须保持有效至完成处理返回。
         * @param Handler 接收字节数和错误的完成回调。
         * @details 上游缺失时异步交付 NotOpen。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 将部分写入原样转交上游。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至完成处理返回。
         * @param Handler 接收字节数和错误的完成回调。
         * @details 上游缺失时异步交付 NotOpen。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 将写半关闭转交给上游并保留读取方向。
         * @param Handler 接收半关闭结果的完成回调。
         * @details 上游缺失时异步交付 NotOpen。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override;

        /**
         * @brief 请求关闭上游并封止本层活动。
         * @return 上游关闭请求结果；上游为空时返回成功。
         * @details 无论结果均封止，退休须另行等待。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override;

        /**
         * @brief 请求取消上游挂起操作。
         * @return 上游取消请求结果；上游为空时返回成功。
         * @details 取消成功不表示连接已经关闭。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override;

        /**
         * @brief 借用装饰器链中的可写上游指针。
         * @return 当前上游观察指针；上游释放后为空。
         * @details Release() 或销毁后不再由本对象保活。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier* override;

        /**
         * @brief 只读借用装饰器链中的上游指针。
         * @return 当前上游观察指针；上游释放后为空。
         * @details Release() 或销毁后不再由本对象保活。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier* override;

        /**
         * @brief 释放上游所有权并断开组合活动的子层关系。
         * @return 移出的上游共享所有权；上游为空时返回空句柄。
         * @details 调用后不再返回原子层。
         */
        [[nodiscard]] auto Release()
            -> SharedIoCarrier override;

        /**
         * @brief 取得当前上游的共享所有权副本。
         * @return 上游共享句柄；未释放且存在上游时非空。
         */
        [[nodiscard]] auto Stream() const noexcept
            -> SharedIoCarrier;

    private:
        /** @brief 保存 facade 的上游、活动和粘滞读取状态。 */
        struct State;

        /** @brief 保存发送目标与载荷的借用视图。 */
        struct SendRequest;

        /** @brief 保存接收输出位置的借用指针。 */
        struct ReceiveRequest;

        /**
         * @brief 从已验证的非空上游构造 facade。
         * @param Request 移交上游共享所有权的构造请求。
         * @details 仅由 Create() 在空值校验后调用。
         */
        explicit Dgram(DgramRequest Request);

        /**
         * @brief 编码数据报并写完整 wire 字节。
         * @param Value 保持 facade 状态有效至协程结束的共享状态。
         * @param Request 借用目标与载荷直至协程结束的发送请求。
         * @return 全部写出时成功，否则返回参数或底层写入错误。
         */
        [[nodiscard]] static auto SendToState(std::shared_ptr<State> Value, SendRequest Request)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 读取地址字段和一次载荷，并写入调用方输出。
         * @param Value 保持 facade 状态有效至协程结束的共享状态。
         * @param Request 借用三个输出位置直至协程结束的接收请求。
         * @return 地址字段读完且载荷读取到字节时成功，否则返回粘滞或传输错误。
         * @details 失败时三个输出可能已部分更新。
         */
        [[nodiscard]] static auto ReceiveFromState(std::shared_ptr<State> Value, ReceiveRequest Request)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 从上游读满调用方缓冲。
         * @param Value 保持 facade 状态有效至协程结束的共享状态。
         * @param[out] Buffer 借用至协程结束的输出缓冲。
         * @return 读满时成功；终态或零进度时保留粘滞失败并返回错误。
         */
        [[nodiscard]] static auto ReadExact(std::shared_ptr<State> Value, std::span<std::uint8_t> Buffer)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 持有数据报 facade 的私有上游和读取状态。 */
        std::shared_ptr<State> State_;
    };

    /** @brief TrustTunnel 数据报 facade 的共享所有权。 */
    using SharedDgram = std::shared_ptr<Dgram>;
}
