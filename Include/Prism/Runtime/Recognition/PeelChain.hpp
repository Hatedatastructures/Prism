/**
 * @file PeelChain.hpp
 * @brief 零拷贝进程内递归代理剥壳流水线。
 * @details 不经内核环回套接字，逐层识别并接入嵌套代理。
 */

#pragma once

#include <Prism/Contracts/Plane/DataPlane.hpp>
#include <Prism/Contracts/Plane/StreamFactory.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Runtime/Recognition/Candidate/Pipeline.hpp>
#include <Prism/Telemetry/Diagnostic/LogContext.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace Prism::Recognition
{
    namespace Net = boost::asio;

    /** @brief 单层剥壳记录。 */
    struct PeeledLayer final
    {
        /** @brief 本层识别出的协议类型。 */
        Prism::Contract::ProtocolType Protocol{Prism::Contract::ProtocolType::Unknown};
        /** @brief 本层命中的候选名称。 */
        std::string CandidateName{};
        /** @brief 本层原本请求的目标地址。 */
        Prism::Network::Target Target{};
    };

    /** @brief 递归剥壳后的最终交付结果。 */
    struct PeelOutcome final
    {
        /** @brief 最内层最终协议数据面；其 AdmissionOwner 已串联全部外层退休链。 */
        Prism::Contract::ProtocolDataPlane Plane{};
        /** @brief 按从外到内顺序记录的已剥离外层列表。 */
        std::vector<PeeledLayer> OuterLayers{};
        /** @brief 本次总共剥离的外层深度（0 表示未触发剥壳）。 */
        std::uint8_t Depth{0};
    };

    /** @brief 零拷贝递归剥壳策略与依赖。 */
    struct PeelPolicy final
    {
        /** @brief 允许的最大嵌套剥壳深度上限。 */
        static constexpr std::uint8_t HardMaxDepth = 8;

        /**
         * @brief 判断当前数据面是否需要继续向内剥壳的回调。
         * @param 1 当前已接纳的数据面只读引用。
         * @param 2 当前已剥离的深度。
         * @return 需要继续向内识别并剥壳时返回 true。
         */
        using ShouldPeelFn =
            std::function<bool(const Prism::Contract::ProtocolDataPlane&, std::uint8_t)>;

        /**
         * @brief 根据内层识别结果解析对应协议接入工厂的回调。
         * @param 1 内层识别结果只读引用。
         * @return 对应协议工厂；无法解析时返回空指针。
         */
        using ResolveFactoryFn =
            std::function<std::shared_ptr<Prism::Contract::StreamFactory>(const RecognizeResult&)>;

        /** @brief 内层协议识别使用的不可变 Profile。 */
        SharedProfile InnerProfile{};
        /** @brief 内层预读与接入使用的共享字节池。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes{};
        /** @brief 内层接入使用的配置代际状态，可为空。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUseState{};
        /** @brief 决定是否继续向内剥壳的谓词。 */
        ShouldPeelFn ShouldPeel{};
        /** @brief 将内层识别结果映射到协议工厂的解析器。 */
        ResolveFactoryFn ResolveFactory{};
        /** @brief 允许的最大剥壳深度，默认 4，自动钳制到 HardMaxDepth。 */
        std::uint8_t MaxDepth{4};
        /** @brief 内层识别使用的单次超时与取消控制。 */
        RecognitionControl Control{};
    };

    /**
     * @class PeelChain
     * @brief 进程内零拷贝递归代理剥壳执行器。
     * @details 逐层剥离外层代理并串联逆序退休链。
     */
    class PeelChain final
    {
    public:
        /**
         * @brief 构造剥壳执行器。
         * @param Policy 按值接收的剥壳策略与依赖。
         * @param Trace 诊断日志上下文。
         */
        explicit PeelChain(PeelPolicy Policy,
            Prism::Diagnose::LogContext Trace = Prism::Diagnose::CaptureCurrentContext());

        /**
         * @brief 对已接纳的外层数据面执行零拷贝进程内递归剥壳。
         * @param InitialPlane 按值移交的最外层协议数据面。
         * @param Metadata 按值移交的请求元数据，将透传给内层协议工厂。
         * @return 成功交付最终内层数据面与剥壳链；超深、环路或内层接入失败返回错误。
         * @note 若外层数据面携带 PostDial 回调，剥壳前会自动完成外层成功回复再读内层首包。
         * @note 任一内层失败时，本方法会逆序关闭并排空全部已剥离外层，避免租约与连接泄漏。
         */
        [[nodiscard]] auto Peel(Prism::Contract::ProtocolDataPlane InitialPlane,
            Prism::Contract::RequestMetadata Metadata) const
            -> Net::awaitable<std::expected<PeelOutcome, Prism::Fault::Failure>>;

    private:
        /** @brief 剥壳策略与工厂解析依赖。 */
        PeelPolicy Policy_;
        /** @brief 诊断日志上下文。 */
        Prism::Diagnose::LogContext Trace_;
    };

} // namespace Prism::Recognition
