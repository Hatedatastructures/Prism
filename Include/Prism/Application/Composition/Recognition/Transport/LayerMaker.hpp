/**
 * @file LayerMaker.hpp
 * @brief 将 TLS 传输 与内层协议组合为一个 Runtime 候选。
 */

#pragma once
#include <Prism/Application/Composition/Recognition/CandidateModel.hpp>
#include <Prism/Application/Composition/Recognition/Transport/TlsModel.hpp>

namespace Prism::Composition::Recognition
{

    /**
     * @class LayerMaker
     * @brief 将 TLS 传输 候选和内层协议接入器组合为一个 Runtime 候选
     * @details 试探阶段不调用协议接入器。
     */
    class LayerMaker
    {
    public:
        /**
         * @brief 构造分层候选
         * @param Options 按值接收的 TLS 传输 识别和提交参数。
         * @param Carrier 按值接收的 TLS carrier 提交回调。
         * @param Inner 按值接收的内层候选；保留其 Spec 和共享接入器。
         * @return 可交给 ProfileBuilder 的分层候选；提交外层后由会话使用内层接入器。
         */
        [[nodiscard]] static auto Make(TlsCandidateOptions Options, CarrierAcceptFn Carrier,
            CandidateBinding Inner)
            -> CandidateBinding;

        /**
         * @brief 使用预备型 传输 回调构造分层候选。
         * @param Options 按值接收的 TLS 识别和提交参数。
         * @param Carrier 按值接收的预备型 carrier 提交回调。
         * @param Inner 按值接收的内层候选，保留其 Spec 和共享接入器。
         * @return 可交给 ProfileBuilder 的分层候选。
         */
        [[nodiscard]] static auto MakePrepared(TlsCandidateOptions Options, CarrierAcceptPreparedFn Carrier,
            CandidateBinding Inner)
            -> CandidateBinding;
    };

} // namespace Prism::Composition::Recognition
