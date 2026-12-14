/**
 * @file TlsProbe.hpp
 * @brief TLS ClientHello 解析、prepare 与 传输 commit 辅助函数。
 */

#pragma once

#include <Prism/Application/Composition/Recognition/Transport/TlsModel.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Handling.hpp>
#include <Prism/Runtime/Recognition/Tls.hpp>

#include <boost/asio/awaitable.hpp>

#include <string>
#include <string_view>
#include <system_error>

namespace Prism::Composition::Recognition
{

    namespace Net = boost::asio;
    namespace Core = Prism::Recognition;

    namespace detail
    {

        /**
         * @brief 查询 TLS 载体或协议候选的稳定名称。
         * @param Carrier 待查询的载体或候选类型。
         * @return 借用静态目录的名称；未找到时返回空视图。
         */
        [[nodiscard]] auto SchemeName(TlsCarrier Carrier) noexcept
            -> std::string_view;

        /**
         * @brief 从预读快照解析 ClientHello 特征。
         * @param Snapshot 调用期间借用的预读快照。
         * @param[out] Features 解析成功时写入的特征；失败或输入不足时不修改。
         * @return 输入不足返回 NeedMore，解析错误返回 Rejected，解析成功返回 Structural。
         */
        [[nodiscard]] auto ParseFeatures(const Core::ProbeSnapshot& Snapshot,
            Core::ClientHelloFeatures& Features)
            -> Core::MatchState;

        /**
         * @brief 同步解析并保存 ClientHello 特征，供无协程热路径直接调用。
         * @param Context 调用期间借用的候选身份和预读快照。
         * @return 成功返回 Accepted 和特征状态，输入不足返回带 NeedMore 标志的 NoMatch，其他失败返回 NoMatch。
         */
        [[nodiscard]] auto PrepareClientHelloSync(const Core::PrepareContext& Context)
            -> Core::PrepareResult;

        /**
         * @brief 仅提取 SNI 与 ECH 标志的零拷贝轻量同步准备，供不需要 RawMessage 的载体使用。
         * @param Context 调用期间借用的候选身份和预读快照。
         * @return 成功返回 Accepted 与轻量特征状态，不足返回带 NeedMore 的 NoMatch，失败返回 NoMatch。
         */
        [[nodiscard]] auto PrepareClientHelloMetaSync(const Core::PrepareContext& Context)
            -> Core::PrepareResult;

        /**
         * @brief 为不需要 RawMessage 的 TLS 候选执行轻量准备。
         * @param Context 按值接收的候选身份和预读快照。
         * @return 等待解析处理，返回轻量准备结果。
         */
        [[nodiscard]] auto PrepareClientHelloMeta(Core::PrepareContext Context)
            -> Net::awaitable<Core::PrepareResult>;

        /**
         * @brief 为 TLS 候选解析并保存 ClientHello 特征。
         * @param Context 按值接收的候选身份和预读快照。
         * @return 等待解析处理；成功返回 Accepted 和特征状态，输入不足返回带 NeedMore 标志的 NoMatch，
         *         其他解析失败返回 NoMatch。
         */
        [[nodiscard]] auto PrepareClientHello(Core::PrepareContext Context)
            -> Net::awaitable<Core::PrepareResult>;

        /**
         * @brief TLS commit 按值接收的请求，不借用 registry 或外层配置。
         */
        struct CommitSchemeRequest
        {
            /** @brief 持有入站载体及 prepared state 的提交上下文。 */
            Core::CommitContext Context;
            /** @brief 按值持有的普通接入回调。 */
            CarrierAcceptFn Accept;
            /** @brief 按值持有的 prepared 接入回调。 */
            CarrierAcceptPreparedFn AcceptPrepared;
            /** @brief 本次提交的 传输 名称。 */
            std::string Scheme;
        };

        /**
         * @brief 从提交请求构造载体名称和已准备的 ClientHello 元数据。
         * @param RequestData 调用期间借用的请求；非空 PreparedState 须指向 ClientHelloFeatures。
         * @return 按值持有的载体元数据；没有准备状态时不填充 SNI 和 ECH 标志。
         */
        [[nodiscard]] auto MetadataFor(const CommitSchemeRequest& RequestData)
            -> Core::CarrierMetadata;

        /**
         * @brief 调用请求中的 传输 接入回调。
         * @param RequestData 借用至异步调用完成的请求。
         * @param Inbound 按值移交的入站载体。
         * @return 等待回调后返回 传输 结果；没有回调时返回 NotSupported 和原载体。
         * @note 优先调用带准备状态的回调；回调异常向调用方传播。
         */
        [[nodiscard]] auto ExecuteCarrier(CommitSchemeRequest& RequestData, Prism::SharedIoTransport Inbound)
            -> Net::awaitable<Core::TransportAcceptResult>;

        /**
         * @brief 将载体失败码映射为识别状态。
         * @param Code 载体返回的领域码。
         * @return Timeout 对应 TimedOut，Canceled 对应 IoError，其余值对应 NoMatch。
         */
        [[nodiscard]] auto CarrierRecognitionStatus(Prism::Fault::Code Code) noexcept
            -> Core::RecognitionStatus;

        /**
         * @brief 将载体失败码映射为识别错误码。
         * @param Code 载体返回的领域码。
         * @return Timeout 对应 timed_out，Canceled 对应 operation_canceled，其余值对应 protocol_error。
         */
        [[nodiscard]] auto CarrierRecognitionError(Prism::Fault::Code Code) noexcept
            -> std::error_code;

        /**
         * @brief 提交 TLS 传输 并映射识别结果。
         * @param RequestData 按值接收并保活至协程完成的提交请求。
         * @return 等待回调后返回识别结果；普通失败优先交还回调载体，否则交还原载体。
         *         回调抛异常时尝试关闭并排空原载体，再返回失败。
         * @note 优先调用带准备状态的回调；异常清理阶段禁用协程取消。
         */
        [[nodiscard]] auto CommitScheme(CommitSchemeRequest RequestData)
            -> Net::awaitable<Core::CommitResult>;

    } // namespace detail

} // namespace Prism::Composition::Recognition
