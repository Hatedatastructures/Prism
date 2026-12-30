/**
 * @file IoInstall.hpp
 * @brief 实际传输字段的原域验证和唯一pin-view移交。
 */
#pragma once

#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Contracts/Plane/DataPlane.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Runtime/Network/ActiveTransport.hpp>
#include <Prism/Runtime/Network/TransportDomain.hpp>

#include <expected>
#include <memory>

namespace Prism::Runtime
{
    /** @brief 验证阶段不移交输入；成功安装后用同一字段消费实际pin alias，不遗留原生副本。 */
    class IoInstall final
    {
    public:
        /**
         * @brief 在接受阶段一次性安装数据面唯一 root owner，覆盖进入 relay 前的失败路径。
         * @param[in,out] Active 接管 root owner 或保留拒绝资源的会话状态。
         * @param[in,out] DataPlane 待安装的数据面；成功后相应字段替换为操作视图。
         * @return 安装成功返回空结果；类型不支持、执行域或安装失败返回错误。
         */
        [[nodiscard]] static auto AcceptedDataPlane(ActTrans& Active,
            Prism::Contract::ProtocolDataPlane& DataPlane)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 在会话 owner 中安装入站载体。
         * @param Active 接管载体或保留拒绝资源的会话 owner。
         * @param Carrier 调用期间借用的载体句柄；成功时替换为须保持至 completion 退出的操作视图。
         * @return 安装成功或载体为空时返回成功；验证或安装失败时返回错误。
         * @details Activity 执行器确定载体的物理执行域。
         * @note 取消和最终关闭由载体实际 owner 负责；此操作不执行半关闭。
         */
        [[nodiscard]] static auto Inbound(ActTrans& Active, Prism::SharedIoTransport& Carrier)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 出站移交与入站遵守同一原域和操作 view 合同，失败不在调用线程回收实物。
         * @param[in,out] Active 接管载体或保留拒绝资源的会话 owner。
         * @param[in,out] Carrier 待移交的载体；成功时替换为操作视图，空载体不操作。
         * @return 安装成功或载体为空时成功；执行域或安装失败时返回错误。
         */
        [[nodiscard]] static auto Outbound(ActTrans& Active, Prism::SharedIoTransport& Carrier)
            -> std::expected<void, Prism::Fault::Failure>;

    private:
        /**
         * @brief 按协议会话 Activity 固定 owner 域；Activity 无效时用载体域保留拒绝输入。
         * @param Activity 按值接收的可选协议活动能力。
         * @param Carrier 同步借用的可选载体，用于回退保留域。
         * @return 成功返回活动域或载体回退域；均不能建立时返回活动域错误。
         */
        [[nodiscard]] static auto CreateProtocolDomain(
            std::shared_ptr<Prism::Contract::TransportAction> Activity,
            const Prism::SharedIoTransport& Carrier)
            -> std::expected<TransportDomain, Prism::Fault::Failure>;

        /**
         * @brief Datagram root session 是唯一关闭 owner，Transport 仅随数据面保活。
         * @param[in,out] Active 接管 session 或保留拒绝资源的会话状态。
         * @param[in,out] Datagram 待安装的数据面；成功后 session 替换为操作视图。
         * @return 安装成功返回空结果；缺少 session、执行域或安装失败返回错误。
         */
        [[nodiscard]] static auto InstallDatagram(ActTrans& Active,
            Prism::Contract::DatagramDataPlane& Datagram)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief Mux root session 是唯一关闭 owner，Transport 仅随数据面保活。
         * @param[in,out] Active 接管 session 或保留拒绝资源的会话状态。
         * @param[in,out] Mux 待安装的数据面；成功后 session 替换为操作视图。
         * @return 安装成功返回空结果；缺少 session、执行域或安装失败返回错误。
         */
        [[nodiscard]] static auto InstallMux(ActTrans& Active, Prism::Contract::MuxRootDataPlane& Mux)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 优先使用 Activity 执行器；只在保留拒绝载体时退回报告执行器。
         * @param Carrier 同步借用的非空载体。
         * @return 成功返回活动域或载体回退域；均不能建立时返回活动域错误。
         */
        [[nodiscard]] static auto CreateDomain(const Prism::SharedIoTransport& Carrier)
            -> std::expected<TransportDomain, Prism::Fault::Failure>;
    };
} // namespace Prism::Runtime
