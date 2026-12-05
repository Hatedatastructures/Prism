/**
 * @file RecAdmit.hpp
 * @brief Session 载体探测、协议识别、接入和上下文装配。
 */

#pragma once
#include <boost/asio/awaitable.hpp>

#include <chrono>
#include <expected>
#include <memory>
#include <optional>

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Runtime/Recognition/CandHandle.hpp>

namespace Prism::Recognition
{
    class Profile;
    struct CarrierMetadata;
    struct RecognizeResult;
}

namespace Prism::Contract
{
    class StrmFact;
}

namespace Prism::Runtime
{

    namespace Net = boost::asio;
    struct RunContext;

    namespace Detail
    {
        /**
         * @brief 按 Native TLS 已协商的 SNI 解析仍属于当前 carrier 的路由候选。
         * @param Profile 可选的识别配置。
         * @param Carrier 本次握手的载体元数据。
         * @param Committed 已提交的候选编号。
         * @return 命中时返回候选；无需路由时为空，路由或载体不合法时返回 ProtocolError。
         */
        [[nodiscard]] auto ResolveNegotiatedTlsRoute(const Prism::Recognition::Profile* Profile,
                                                     const Prism::Recognition::CarrierMetadata& Carrier,
                                                     Prism::Recognition::CandidateId Committed)
            -> std::expected<std::optional<Prism::Recognition::CandHandle>, Prism::Fault::Failure>;
    }

    /**
     * @class RecAdmit
     * @brief 识别与协议接入 owner
     */
    class RecAdmit final
    {
    public:
        /**
         * @brief 按载体、识别和协议接入阶段移交唯一数据面。
         * @param Run 借用的会话运行上下文，须保持至协程结束；异步步骤更新识别和数据面状态。
         * @return 接入完成返回成功；输入无效或各阶段失败返回对应故障。
         * @note 缺少服务或字节池时先请求关闭；关闭失败优先返回其错误，不表示资源已退休。
         */
        [[nodiscard]] static auto Run(RunContext& Run)
            -> Net::awaitable<Prism::Fault::Failure>;

    private:
        /**
         * @brief 按配置探测原始入站载体，必要时执行 Native TLS 接入。
         * @param Run 借用的会话运行上下文，须保持至协程结束；成功探测后更新入站载体。
         * @return 等待探测或握手结束，成功返回空故障，失败返回对应故障。
         */
        static auto ProbeCarrier(RunContext& Run)
            -> Net::awaitable<Prism::Fault::Failure>;

        /**
         * @brief 使用剩余握手预算升级 Native TLS 并安装载体。
         * @param Run 借用的上下文，须保持至协程结束；持有入站载体和会话服务。
         * @param HandshakeDeadline 握手阶段共用的绝对截止时间。
         * @return 等待升级与安装结束，成功返回空故障，失败返回对应故障。
         */
        static auto CommitNativeTls(RunContext& Run,
                                    std::chrono::steady_clock::time_point HandshakeDeadline)
            -> Net::awaitable<Prism::Fault::Failure>;

        /**
         * @brief 按握手后的真实 SNI 选择同一 TLS carrier 的路由目标。
         * @param Run 包含识别结果和配置的上下文；切换候选时清除旧准备状态。
         * @return 路由有效或无需路由时为 true，路由无效时为 false。
         */
        [[nodiscard]] static auto ApplyNegotiatedTlsRoute(RunContext& Run)
            -> bool;

        /**
         * @brief 执行配置的协议识别并处理取消和握手后路由。
         * @param Run 借用的会话上下文，须保持至协程结束；保存识别输入与结果。
         * @return 等待识别结束，成功返回空故障，失败或取消返回对应故障。
         */
        static auto Recognize(RunContext& Run)
            -> Net::awaitable<Prism::Fault::Failure>;

        /**
         * @brief 为识别结果解析协议接入工厂。
         * @param Run 包含识别结果、候选解析器和默认工厂的上下文。
         * @return 返回工厂句柄；无 profile 的分支可能返回空句柄，识别或解析失败返回错误。
         */
        static auto ResolveFactory(RunContext& Run)
            -> std::expected<std::shared_ptr<Prism::Contract::StrmFact>, Prism::Fault::Failure>;

        /**
         * @brief 将接入后的账户、目标及协议值发布到现有会话登记项。
         * @param Run 保存数据面和可选登记令牌的上下文。
         * @return 更新失败返回 Canceled；没有有效令牌或更新成功时返回空故障。
         */
        static auto PublishSessionRegistration(RunContext& Run)
            -> Prism::Fault::Failure;

        /**
         * @brief 调用协议工厂接入并安装数据面，随后发布登记值。
         * @param Run 借用的上下文，须保持至协程结束；持有识别结果与输出数据面。
         * @param Acceptor 按值持有的协议接入工厂，可为空。
         * @return 接入和登记更新成功返回空故障；预备载体安装失败优先返回其错误，否则空工厂返回 NotSupported。
         */
        static auto Accept(RunContext& Run, std::shared_ptr<Prism::Contract::StrmFact> Acceptor)
            -> Net::awaitable<Prism::Fault::Failure>;

        /**
         * @brief 将识别结果的故障码和原生错误整理为 Failure。
         * @param Result 已完成的识别结果。
         * @param Fallback 结果故障码为 Success 时使用的替代码。
         * @return 使用结果故障码或替代码，并保留原生错误。
         */
        [[nodiscard]] static auto
        RecognitionFailure(const Prism::Recognition::RecognizeResult& Result,
                           const Prism::Fault::Code Fallback = Prism::Fault::Code::ProtocolError) noexcept
            -> Prism::Fault::Failure;
    };
} // namespace Prism::Runtime
