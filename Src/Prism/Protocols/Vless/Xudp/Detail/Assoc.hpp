/** @file Assoc.hpp @brief 每 id 独立的 DNS/send/receive 全阶段期限和真实 drain。 */
#pragma once
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <system_error>
#include <utility>
#include <vector>
#include <Prism/Protocols/Vless/Xudp/Detail/State.hpp>
#include <Prism/Protocols/Common/Datagram/Deadline.hpp>
#include <Prism/Foundation/Utility/FlowSink.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/ip/udp.hpp>

namespace Prism::Vless::Xudp
{
    /**
     * @brief 根据根会话和关联身份创建流量观察对象。
     * @param Root 借用的根状态句柄。
     * @param Value 借用的关联句柄。
     * @return 绑定会话、关联和账户身份的流量观察对象。
     */
    [[nodiscard]] auto MakeTrafficObservation(
        const std::shared_ptr<State> &Root,
        const std::shared_ptr<Association> &Value)
        -> Prism::Foundation::TrafficObservation;

    /**
     * @brief 检查关联的 socket、队列和任务是否已退休。
     * @param Value 共享持有的关联，不可为空。
     * @return 全部退休时返回 true，否则返回 false。
     */
    [[nodiscard]] auto AssociationPhysicallyRetired(
        const std::shared_ptr<Association>& Value) noexcept
        -> bool;

    /**
     * @brief 完成一次关联观测并释放流租约。
     * @param Root 借用的根状态句柄。
     * @param Value 借用的关联句柄；重复调用不会重复上报。
     */
    auto FinishAssociation(
        const std::shared_ptr<State>& Root,
        const std::shared_ptr<Association>& Value)
        -> void;

    /**
     * @brief 从退休关联链中移除指定关联。
     * @param Root 借用的根状态句柄。
     * @param Value 要移除的关联句柄。
     */
    auto UnlinkRetiringAssociation(
        const std::shared_ptr<State>& Root,
        const std::shared_ptr<Association>& Value)
        -> void;

    /**
     * @brief 取消关联并尝试排空其任务。
     * @param Root 借用的根状态句柄，须保持有效至协程结束。
     * @param Value 借用的关联句柄，须保持有效至协程结束。
     * @return 等待排空尝试结束；实体已退休返回 true，否则返回 false。
     */
    auto DrainAssociation(const std::shared_ptr<State>& Root,
        const std::shared_ptr<Association>& Value)
        -> Net::awaitable<bool>;

    /**
     * @brief 重试退休活动关联与已结束关联。
     * @param Root 借用的根状态句柄，须保持有效至协程结束。
     * @return 所有关联均退休时返回 true，否则返回 false。
     * @note 只有实体退休后才释放流租约。
     */
    auto RetireAssociationOwners(const std::shared_ptr<State>& Root)
        -> Net::awaitable<bool>;

    /**
     * @brief 更新关联活动时间并刷新期限。
     * @param Root 借用的根状态句柄。
     * @param Value 借用的关联句柄。
     */
    auto Touch(const std::shared_ptr<State>& Root, const std::shared_ptr<Association>& Value)
        -> void;
    /**
     * @brief 为目标地址族打开或复用关联 socket。
     * @param Root 借用的根状态句柄，用于记录错误。
     * @param Value 借用的关联句柄。
     * @param Target 需要发送的目标端点。
     * @return socket 可用时返回 true，否则返回 false。
     */
    auto OpenSocket(const std::shared_ptr<State>& Root,
        const std::shared_ptr<Association>& Value, Net::ip::udp::endpoint Target)
        -> bool;
    /**
     * @brief 解析目标并发送一条数据报。
     * @param Root 共享持有的根状态。
     * @param Value 共享持有的关联。
     * @param Packet 移交的帧及载荷。
     * @return 等待发送结束；成功返回 Success，否则返回对应错误码。
     */
    auto Send(std::shared_ptr<State> Root, std::shared_ptr<Association> Value, Frame Packet)
        -> Net::awaitable<Prism::Fault::Code>;
    /**
     * @brief 消费关联帧并驱动目标解析和发送。
     * @param Root 共享持有的根状态。
     * @param Value 共享持有的关联。
     * @return 等待发送循环结束并请求取消关联。
     */
    auto Work(std::shared_ptr<State> Root, std::shared_ptr<Association> Value)
        -> Net::awaitable<void>;
    /**
     * @brief 接收关联 socket 回包并交给根写入器。
     * @param Root 共享持有的根状态。
     * @param Value 共享持有的关联。
     * @return 等待接收循环结束并请求取消关联。
     * @note 地址族切换时丢弃旧 socket 代次的读取结果。
     */
    auto Receive(std::shared_ptr<State> Root, std::shared_ptr<Association> Value)
        -> Net::awaitable<void>;
    /**
     * @brief 监视关联的空闲和发送期限。
     * @param Root 共享持有的根状态。
     * @param Value 共享持有的关联。
     * @return 等待期限任务结束；超时会请求取消关联。
     */
    auto Idle(std::shared_ptr<State> Root, std::shared_ptr<Association> Value)
        -> Net::awaitable<void>;
    /**
     * @brief 在根执行器上运行带取消槽的关联发送循环。
     * @param Root 共享持有的根状态。
     * @param Value 共享持有的关联。
     * @return 等待发送循环结束。
     */
    auto RunWorker(std::shared_ptr<State> Root, std::shared_ptr<Association> Value)
        -> Net::awaitable<void>;
    /**
     * @brief 启动并排空关联的发送、接收和期限任务。
     * @param Root 共享持有的根状态。
     * @param Value 共享持有的关联。
     * @return 等待本轮任务排空和退休处理结束。
     * @note 关联未物理退休时保留资源并记录失败。
     */
    auto RunAssociation(std::shared_ptr<State> Root, std::shared_ptr<Association> Value)
        -> Net::awaitable<void>;
    /**
     * @brief 发送拒绝关联的 End 帧。
     * @param Root 共享持有的根状态。
     * @param Id 要拒绝的会话标识。
     * @return 等待写入结束；失败记录在根状态中。
     */
    auto RejectAssociation(std::shared_ptr<State> Root, std::uint16_t Id)
        -> Net::awaitable<void>;
    /**
     * @brief 预约关联并启动其后台任务。
     * @param Root 共享持有的根状态。
     * @param Packet 移交的首帧。
     * @return 成功启动关联或成功安排拒绝任务时返回 true，否则返回 false。
     */
    auto StartAssociation(std::shared_ptr<State> Root, Frame Packet)
        -> bool;
}
