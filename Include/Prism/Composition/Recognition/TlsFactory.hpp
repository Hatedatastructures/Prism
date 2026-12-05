/**
 * @file TlsFactory.hpp
 * @brief TLS carrier Runtime 候选工厂及其类型化回调入口。
 */

#pragma once

#include <utility>

#include <Prism/Composition/Recognition/TlsModel.hpp>

namespace Prism::Composition::Recognition
{

    namespace Net = boost::asio;
    namespace Core = Prism::Recognition;

    /**
     * @class TlsFactory
     * @brief 构造 TLS carrier Runtime 候选。
     */
    class TlsFactory
    {
    public:
        /**
         * @brief 构造使用普通 carrier 接入回调的 TLS 候选。
         * @param Options TLS 识别规则；候选按值拥有其中的字符串。
         * @param Accept winner 提交后执行的 carrier 接入回调；运行期取消和关闭由回调及协议 owner 负责。
         * @return 可提交到 Profile 的 binding。提交时普通失败优先交还回调载体，否则交还原载体；
         *         回调抛异常时尝试关闭并排空原载体。
         */
        [[nodiscard]] static auto Make(TlsCandidateOptions Options, CarrierAcceptFn Accept)
            -> TlsCandidateBinding;

        /**
         * @brief 构造需要 prepared ClientHello 的 TLS 候选。
         * @param Options TLS 识别规则；候选按值拥有其中的字符串。
         * @param Accept 按值接收 prepared state 和入站载体的接入回调；最终关闭由协议 owner 负责。
         * @return 可提交到 Profile 的 binding。提交时普通失败优先交还回调载体，否则交还原载体；
         *         回调抛异常时尝试关闭并排空原载体。
         */
        [[nodiscard]] static auto MakePrepared(TlsCandidateOptions Options, CarrierAcceptPreparedFn Accept)
            -> TlsCandidateBinding;

    private:
        /**
         * @brief 根据 TLS 匹配选项构造候选检查和提交绑定。
         * @param Options 按值接收的识别规则；空 scheme 使用载体默认值。
         * @param Accept 普通载体接入回调，可为空。
         * @param AcceptPrepared 接收已准备 ClientHello 的回调，可为空。
         * @return 持有匹配策略和接入回调的候选绑定。
         */
        [[nodiscard]] static auto MakeBinding(TlsCandidateOptions Options, CarrierAcceptFn Accept,
                                              CarrierAcceptPreparedFn AcceptPrepared)
            -> TlsCandidateBinding;
    };

} // namespace Prism::Composition::Recognition
