/**
 * @file CandPrep.hpp
 * @brief cleartext/opaque 候选的 probe、认证准备和 replay 提交辅助函数。
 */

#pragma once

#include <boost/asio/awaitable.hpp>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>

#include <Prism/Composition/Recognition/CandModel.hpp>
#include <Prism/Account/AuthPort.hpp>
#include <Prism/Protocols/Vless/Types.hpp>
#include <Prism/Protocols/Vmess/Types.hpp>
#include <Prism/Protocols/Vmess/ReqCodec.hpp>

namespace Prism::Vmess
{
    class Binding;
}

namespace Prism::Composition::Recognition
{

    namespace Net = boost::asio;
    namespace Core = Prism::Recognition;

    namespace detail
    {

        /**
         * @brief 读取预读快照的字节视图。
         * @param Snapshot 提供共享存储的快照。
         * @return 借用快照存储的字节视图；使用时须保活存储。
         */
        [[nodiscard]] auto SnapshotBytes(const Core::ProbeSnapshot& Snapshot)
            -> std::span<const std::uint8_t>;

        /**
         * @brief 将预读快照借用为文本视图。
         * @param Snapshot 提供共享存储的快照。
         * @return 借用快照存储的文本视图；使用时须保活存储。
         */
        [[nodiscard]] auto SnapshotText(const Core::ProbeSnapshot& Snapshot)
            -> std::string_view;

        /**
         * @brief 检查原生错误是否表示协议解析需要更多数据。
         * @param Error 待检查的错误码。
         * @return 与 Prism NeedMore 错误相同时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsNeedMore(std::error_code Error) noexcept
            -> bool;

        /**
         * @brief 构造候选已接受的准备结果。
         * @param Id 对应的候选标识。
         * @return 状态为 Accepted 的结果。
         */
        [[nodiscard]] auto Accepted(Core::CandidateId Id)
            -> Core::PrepareResult;

        /**
         * @brief 构造候选不匹配的准备结果。
         * @param Id 对应的候选标识。
         * @return 状态为 NoMatch 的结果。
         */
        [[nodiscard]] auto NoMatch(Core::CandidateId Id)
            -> Core::PrepareResult;

        /**
         * @brief 构造需要继续预读的准备结果。
         * @param Id 对应的候选标识。
         * @return 状态为 NoMatch 且 NeedMore 为 true 的结果。
         */
        [[nodiscard]] auto NeedMore(Core::CandidateId Id)
            -> Core::PrepareResult;

        /**
         * @brief 在候选胜出后提交输入载体。
         * @param Context 按值接收的入站载体及污染状态。
         * @return 等待提交处理；未污染且载体存在时返回 Accepted 和载体，污染返回 Polluted，缺少载体返回 IoError。
         */
        [[nodiscard]] auto CommitReplay(Core::CommitContext Context)
            -> Net::awaitable<Core::CommitResult>;

        /**
         * @brief 检查快照中的 HTTP/1.1 请求头结构。
         * @param Snapshot 调用期间借用的预读快照。
         * @return 输入不足返回 NeedMore，超限或结构无效返回 Rejected，结构有效返回 Structural。
         * @note 此处不判断目标语义或完成认证。
         */
        [[nodiscard]] auto InspectHttp(const Core::ProbeSnapshot& Snapshot)
            -> Core::MatchState;

        /**
         * @brief 检查快照中的 SOCKS5 问候结构。
         * @param Snapshot 调用期间借用的预读快照。
         * @return 输入不足返回 NeedMore，解析失败或方法列表为空返回 Rejected，否则返回 Structural。
         */
        [[nodiscard]] auto InspectSocks5(const Core::ProbeSnapshot& Snapshot)
            -> Core::MatchState;

        /**
         * @brief 检查快照中的 VLESS 请求结构和命令。
         * @param Snapshot 调用期间借用的预读快照。
         * @return 输入不足返回 NeedMore，解析或命令无效返回 Rejected，否则返回 Structural。
         * @note 结构匹配不代表凭据已认证。
         */
        [[nodiscard]] auto InspectVless(const Core::ProbeSnapshot& Snapshot)
            -> Core::MatchState;

        /**
         * @brief 估计 VLESS 请求解析的下一字节边界。
         * @param Snapshot 调用期间借用的预读快照。
         * @return 推进解析所需的最小总字节数；无需更多字节或无法确定有效边界时返回零。
         */
        [[nodiscard]] auto VlessNextBoundary(const Core::ProbeSnapshot& Snapshot)
            -> std::size_t;

        /**
         * @brief 检查快照中的 Trojan 请求结构和命令。
         * @param Snapshot 调用期间借用的预读快照。
         * @return 输入不足返回 NeedMore，解析或命令无效返回 Rejected，否则返回 Structural。
         * @note 结构匹配不代表凭据已认证。
         */
        [[nodiscard]] auto InspectTrojan(const Core::ProbeSnapshot& Snapshot)
            -> Core::MatchState;

        /**
         * @brief 按最低长度检查不透明候选的预读数据。
         * @param Snapshot 调用期间借用的预读快照。
         * @param MinimumBytes 所需的最少字节数。
         * @return 字节数不足返回 NeedMore，否则返回 Structural；此处不认证内容。
         */
        [[nodiscard]] auto InspectOpaqueLength(const Core::ProbeSnapshot& Snapshot, std::size_t MinimumBytes)
            -> Core::MatchState;

        /** @brief 保存 VLESS 候选准备所需的身份、认证器和预读快照。 */
        struct VlessPrepareRequest
        {
            /** @brief 候选标识。 */
            Core::CandidateId Id{Core::InvalidCandidate};
            /** @brief 没有认证器时使用的 VLESS UUID。 */
            std::array<std::uint8_t, Prism::Vless::UuidLen> Uuid{};
            /** @brief 可选的共享认证器。 */
            Prism::SharedAuthenticator AuthenticatorOwner{};
            /** @brief 按值持有的预读快照。 */
            Core::ProbeSnapshot Snapshot{};
            /** @brief 是否允许 UDP 命令。 */
            bool UdpEnabled{true};
        };

        /** @brief 保存 Trojan 候选准备所需的密码、协议开关和预读快照。 */
        struct TrojanPrepareRequest
        {
            /** @brief 候选标识。 */
            Core::CandidateId Id{Core::InvalidCandidate};
            /** @brief 用于候选认证的拥有型密码。 */
            std::string Password;
            /** @brief 是否允许 TCP 连接命令。 */
            bool EnableTcp{true};
            /** @brief 是否允许 UDP 关联命令。 */
            bool EnableUdp{false};
            /** @brief 可选的共享认证器。 */
            Prism::SharedAuthenticator AuthenticatorOwner{};
            /** @brief 按值持有的预读快照。 */
            Core::ProbeSnapshot Snapshot{};
        };

        /** @brief 保存 AnyTLS 候选准备所需的密码和预读快照。 */
        struct AnytlsPrepareRequest
        {
            /** @brief 候选标识。 */
            Core::CandidateId Id{Core::InvalidCandidate};
            /** @brief 用于候选认证的拥有型密码。 */
            std::string Password;
            /** @brief 按值持有的预读快照。 */
            Core::ProbeSnapshot Snapshot{};
        };

        /**
         * @brief 解析 VLESS 请求并检查候选凭据及 UDP 开关。
         * @param RequestData 按值接收的候选、认证器和快照。
         * @return 凭据和请求满足条件时返回 Accepted；解析、UDP 策略或凭据检查失败返回 NoMatch。
         * @note 认证器存在时只检查凭据，不在此处申请账户租约。
         */
        [[nodiscard]] auto PrepareVless(VlessPrepareRequest RequestData)
            -> Core::PrepareResult;

        /**
         * @brief 检查 Trojan 凭据、请求和启用的命令。
         * @param RequestData 按值接收的候选、密码、认证器和快照。
         * @return 检查通过返回 Accepted；数据不足、认证或请求及命令检查失败返回 NoMatch。
         * @note 认证器存在时只检查凭据，不在此处申请账户租约。
         */
        [[nodiscard]] auto PrepareTrojan(TrojanPrepareRequest RequestData)
            -> Core::PrepareResult;

        /** @brief 记录 VMess 请求探测状态、解析结果和消耗字节数。 */
        struct VmessRequestInspection final
        {
            /** @brief 本次试探的匹配状态。 */
            Core::MatchState State{Core::MatchState::Rejected};
            /** @brief 解析成功时的 VMess 命令。 */
            std::optional<Prism::Vmess::Command> Command;
            /** @brief 输入不足时可能改变结果所需的总字节数；未知时为空。 */
            std::optional<std::size_t> RequiredBytes;
            /** @brief 成功解析的 VMess 请求。 */
            std::optional<Prism::Vmess::Message> Request;
            /** @brief 解析成功时消耗的字节数。 */
            std::size_t Consumed{0};
        };

        /**
         * @brief 使用指定 UUID 解析并检查 VMess 请求。
         * @param Uuid 调用期间借用的候选 UUID。
         * @param Snapshot 调用期间借用的预读快照。
         * @return 输入不足返回 NeedMore 和可用边界；解析或命令无效返回 Rejected；
         *         成功返回 Authenticated、请求、命令及消耗字节数。
         */
        [[nodiscard]] auto InspectVmessUuid(const std::array<std::uint8_t, 16>& Uuid,
                                            const Core::ProbeSnapshot& Snapshot)
            -> VmessRequestInspection;

        /** @brief 保存 VMess 候选准备所需的凭据、绑定和预读快照。 */
        struct VmessPrepareRequest final
        {
            /** @brief 候选标识。 */
            Core::CandidateId Id{Core::InvalidCandidate};
            /** @brief 没有凭据域视图时使用的 VMess UUID。 */
            std::array<std::uint8_t, 16> Uuid{};
            /** @brief 可选的账户凭据域视图。 */
            Prism::Account::CredentialIndexView Credentials;
            /** @brief 按值持有的预读快照。 */
            Core::ProbeSnapshot Snapshot{};
            /** @brief 是否允许 UDP 命令。 */
            bool UdpEnabled{true};
            /** @brief 可选的共享 VMess 绑定。 */
            std::shared_ptr<const Prism::Vmess::Binding> Binding;
        };

        /**
         * @brief 合并一次 VMess 凭据试探的结果。
         * @param State 按引用更新的累计结果。
         * @param Trial 调用期间借用的本次试探结果。
         * @note 认证结果优先；待预读边界取最小值，任一边界未知时保留未知。
         */
        auto UpdateVmessTrial(VmessRequestInspection& State, const VmessRequestInspection& Trial)
            -> void;

        /** @brief 同步借用本次 probe 状态和快照；ForEachCredential 返回后不保存任何材料引用。 */
        struct VmessCredentialTrial final
        {
            /** @brief 同步借用并更新的累计试探状态。 */
            VmessRequestInspection& State;
            /** @brief 同步借用的预读快照。 */
            const Core::ProbeSnapshot& Snapshot;

            /**
             * @brief 对一种 UUID 凭据试探快照并更新累计结果。
             * @param 1 同步借用的账户绑定，本回调不使用。
             * @param Material 同步借用的凭据材料。
             */
            auto operator()(const std::shared_ptr<const Prism::Account::AcctBind>&,
                            const Prism::Account::CredentialMaterial& Material) const
                -> void;
        };

        /**
         * @brief 使用凭据域或固定 UUID 准备 VMess 候选。
         * @param RequestData 按值接收的候选、凭据、快照和可选绑定。
         * @return 认证通过返回 Accepted；数据不足返回带 NeedMore 标志和可用边界的 NoMatch，其余返回 NoMatch。
         * @note 已解析请求且绑定存在时，结果还持有准备好的入站状态。
         */
        [[nodiscard]] auto PrepareVmess(VmessPrepareRequest RequestData)
            -> Core::PrepareResult;

        /**
         * @brief 检查 AnyTLS 首部中的密码摘要。
         * @param Snapshot 调用期间借用的预读快照。
         * @param Password 调用期间借用的候选密码。
         * @return 摘要不足返回 NeedMore，验证失败返回 Rejected，验证成功返回 Authenticated。
         */
        [[nodiscard]] auto InspectAnytls(const Core::ProbeSnapshot& Snapshot, std::string_view Password)
            -> Core::MatchState;

        /**
         * @brief 使用候选密码准备 AnyTLS 认证结果。
         * @param RequestData 按值接收的候选、密码和快照。
         * @return 摘要不足返回带 NeedMore 标志的 NoMatch，验证失败返回 NoMatch，验证成功返回 Accepted。
         */
        [[nodiscard]] auto PrepareAnytls(AnytlsPrepareRequest RequestData)
            -> Core::PrepareResult;

        /**
         * @brief 创建将提交上下文交给 CommitReplay 的回调。
         * @return 按值持有的提交回调；调用后等待其异步提交结果。
         */
        [[nodiscard]] auto CommitFor()
            -> Core::CommitFn;

        /**
         * @brief 为缺省候选身份和名称填入默认值。
         * @param Options 按值接收的候选选项。
         * @param Name 调用期间借用的默认名称。
         * @return 无效标识替换为零、空名称替换为默认名称后的选项。
         */
        [[nodiscard]] auto NormalizeOptions(CandidateOptions Options, std::string_view Name)
            -> CandidateOptions;

        /**
         * @brief 从选项构造候选元数据和提交回调。
         * @param Options 按值接收的候选选项。
         * @param Name 调用期间借用的默认名称。
         * @param Protocol 要写入候选的协议类型。
         * @return 已规范化身份与名称、包含提交回调的候选规格。
         */
        [[nodiscard]] auto BaseSpec(CandidateOptions Options, std::string_view Name,
                                    Prism::Contract::ProtocolType Protocol)
            -> Core::CandidateSpec;

    } // namespace detail

} // namespace Prism::Composition::Recognition
