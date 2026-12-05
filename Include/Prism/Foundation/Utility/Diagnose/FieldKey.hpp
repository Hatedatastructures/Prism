/**
 * @file FieldKey.hpp
 * @brief Diagnose 编译期字段定义和类型化 key。
 */
#pragma once

#include <Prism/Foundation/Identifier/Id.hpp>

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace Prism::Diagnose
{

    /**
     * @brief Diagnose 日志字段的稳定数字标识。
     * @details 不得改变既有枚举值的数值编码。
     */
    enum class FieldId : std::uint8_t
    {
        /** @brief Worker 身份 ID，并参与固定人类前缀。 */
        Worker,
        /** @brief Session 身份 ID，并参与固定人类前缀。 */
        Session,
        /** @brief 关联同一请求或操作的 ID。 */
        Correlation,
        /** @brief 进程身份 ID。 */
        Process,
        /** @brief 当前配置 generation ID。 */
        Generation,
        /** @brief 生命周期任务 ID。 */
        Task,
        /** @brief 管理面操作 ID。 */
        Operation,
        /** @brief 识别出的协议名称。 */
        Protocol,
        /** @brief 选中的路由标识。 */
        Route,
        /** @brief 多路复用子流 ID。 */
        Stream,
        /** @brief 承载协议或传输方式名称。 */
        Carrier,
        /** @brief TLS ClientHello 中的服务器名称。 */
        Sni,
        /** @brief TLS 协商协议名称。 */
        Alpn,
        /** @brief TLS 协议版本名称。 */
        TlsVersion,
        /** @brief 当前处理阶段名称。 */
        Stage,
        /** @brief 当前阶段的结果或状态名称。 */
        Status,
        /** @brief Prism 内部错误码名称。 */
        FaultCode,
        /** @brief 系统或底层库错误文本。 */
        NativeError,
        /** @brief 阶段或操作耗时，单位为毫秒。 */
        ElapsedMs,
    };

    /**
     * @brief 字段值写入日志快照时采用的编码类别。
     */
    enum class FieldValueKind : std::uint8_t
    {
        /** @brief 无符号整数或强类型 ID 的数值表示。 */
        Unsigned,
        /** @brief 枚举底层值的无符号表示。 */
        Enumeration,
        /** @brief 独立存储的布尔值。 */
        Boolean,
        /** @brief 按字段 MaxLength 限制的短 UTF-8 文本。 */
        ShortText,
        /** @brief 允许较大配置上限、仍需限长的 UTF-8 文本。 */
        BoundedText,
    };

    /**
     * @brief 判断字段值类别是否为文本。
     * @param Kind 待检查的值类别。
     * @return 类别为 ShortText 或 BoundedText 时返回 true，否则返回 false。
     */
    [[nodiscard]] constexpr auto IsTextFieldKind(const FieldValueKind Kind) noexcept
        -> bool
    {
        return Kind == FieldValueKind::ShortText || Kind == FieldValueKind::BoundedText;
    }

    /**
     * @brief 指定字段在人类可读日志中的可见性。
     */
    enum class FieldVisibility : std::uint8_t
    {
        /** @brief 可出现在 HumanWithFields 输出中。 */
        HumanVisible,
        /** @brief 只出现在 Structured 输出中。 */
        StructuredOnly,
    };

    /**
     * @brief 获取字段 ID 对应的稳定名称。
     * @param Id 要查询的字段 ID。
     * @return 已知 ID 对应的名称；若传入未定义的枚举值，则返回空字符串视图。
     */
    [[nodiscard]] constexpr auto FieldName(const FieldId Id) noexcept
        -> std::string_view
    {
        switch (Id)
        {
        case FieldId::Worker:
            return "Worker";
        case FieldId::Session:
            return "Session";
        case FieldId::Correlation:
            return "Correlation";
        case FieldId::Process:
            return "Process";
        case FieldId::Generation:
            return "Generation";
        case FieldId::Task:
            return "Task";
        case FieldId::Operation:
            return "Operation";
        case FieldId::Protocol:
            return "Protocol";
        case FieldId::Route:
            return "Route";
        case FieldId::Stream:
            return "Stream";
        case FieldId::Carrier:
            return "Carrier";
        case FieldId::Sni:
            return "Sni";
        case FieldId::Alpn:
            return "Alpn";
        case FieldId::TlsVersion:
            return "TlsVersion";
        case FieldId::Stage:
            return "Stage";
        case FieldId::Status:
            return "Status";
        case FieldId::FaultCode:
            return "FaultCode";
        case FieldId::NativeError:
            return "NativeError";
        case FieldId::ElapsedMs:
            return "ElapsedMs";
        }
        return {};
    }

    /**
     * @brief 描述一个字段的编译期元数据。
     * @tparam IdValue 字段在日志记录中的稳定 ID。
     * @tparam Value 字段声明值类型；非文本输入须精确匹配，文本输入须为无用户转换的 Text::ViewInput。
     * @tparam KindValue 字段的编码类别，决定快照保存数值、布尔值还是文本。
     * @tparam VisibilityValue 字段在人类可读输出中的可见性策略。
     * @tparam MaxLengthValue 文本字段允许的最大 UTF-8 字节数；非文本字段不使用此值。
     * @tparam SensitiveValue 是否在字段进入异步提交记录前执行敏感文本脱敏。
     * @tparam ContextIdentityValue 是否将该字段作为上下文身份的一部分处理。
     * @details 领域文本类型须先取得稳定视图。
     */
    template <FieldId IdValue, typename Value, FieldValueKind KindValue,
              FieldVisibility VisibilityValue = FieldVisibility::StructuredOnly,
              std::size_t MaxLengthValue = 0U, bool SensitiveValue = false, bool ContextIdentityValue = false>
    struct FieldDefinition final
    {
        /** @brief 字段声明使用的值类型。 */
        using ValueType = Value;
        /** @brief 日志字段的稳定标识。 */
        static constexpr FieldId Id = IdValue;
        /** @brief 字段值的快照编码类别。 */
        static constexpr FieldValueKind Kind = KindValue;
        /** @brief 字段在人类可读日志中的可见性。 */
        static constexpr FieldVisibility Visibility = VisibilityValue;
        /** @brief 文本字段允许的最大 UTF-8 字节数。 */
        static constexpr std::size_t MaxLength = MaxLengthValue;
        /** @brief 字段是否在异步提交前执行敏感文本脱敏。 */
        static constexpr bool Sensitive = SensitiveValue;
        /** @brief 字段是否作为上下文身份的一部分。 */
        static constexpr bool ContextIdentity = ContextIdentityValue;
        /** @brief 与字段标识对应的稳定名称。 */
        static constexpr std::string_view Name = FieldName(IdValue);
    };

    /**
     * @brief 将字段定义包装为可用于上下文读写的类型化 key。
     * @tparam Definition 提供 ValueType 和 Id 成员的字段定义类型，通常为 FieldDefinition 实例化。
     */
    template <typename Definition>
    struct FieldKey final
    {
        /** @brief 此键包装的字段定义类型。 */
        using DefinitionType = Definition;
        /** @brief 此键接受的字段声明值类型。 */
        using ValueType = typename Definition::ValueType;

        /** @brief 所包装字段定义的稳定标识。 */
        static constexpr FieldId Id = Definition::Id;
    };

    /**
     * @brief Prism 各模块共享的内置字段定义和类型化 key。
     * @details key 可用于 LogContext 的类型化接口。
     */
    namespace Fields
    {
        /** @brief 工作线程身份字段的类型和编码定义。 */
        using WorkerDefinition = FieldDefinition<FieldId::Worker, Prism::WorkerId, FieldValueKind::Unsigned,
                                                 FieldVisibility::HumanVisible, 0U, false, true>;
        /** @brief 会话身份字段的类型和编码定义。 */
        using SessionDefinition =
            FieldDefinition<FieldId::Session, Prism::SessionId, FieldValueKind::Unsigned,
                            FieldVisibility::HumanVisible, 0U, false, true>;
        /** @brief 请求或操作关联身份字段的类型和编码定义。 */
        using CorrelationDefinition =
            FieldDefinition<FieldId::Correlation, Prism::RequestId, FieldValueKind::Unsigned>;
        /** @brief 进程身份字段的类型和编码定义。 */
        using ProcessDefinition =
            FieldDefinition<FieldId::Process, Prism::ProcessId, FieldValueKind::Unsigned>;
        /** @brief 配置代次字段的类型和编码定义。 */
        using GenerationDefinition =
            FieldDefinition<FieldId::Generation, Prism::GenerationId, FieldValueKind::Unsigned>;
        /** @brief 生命周期任务身份字段的类型和编码定义。 */
        using TaskDefinition = FieldDefinition<FieldId::Task, Prism::TaskId, FieldValueKind::Unsigned>;
        /** @brief 管理操作身份字段的类型和编码定义。 */
        using OperationDefinition =
            FieldDefinition<FieldId::Operation, Prism::OperationId, FieldValueKind::Unsigned>;
        /** @brief 协议名称字段的类型和编码定义。 */
        using ProtocolDefinition =
            FieldDefinition<FieldId::Protocol, std::string_view, FieldValueKind::ShortText,
                            FieldVisibility::StructuredOnly, 64U>;
        /** @brief 路由标识字段的类型和编码定义。 */
        using RouteDefinition = FieldDefinition<FieldId::Route, std::string_view, FieldValueKind::ShortText,
                                                FieldVisibility::StructuredOnly, 64U>;
        /** @brief 多路复用流身份字段的类型和编码定义。 */
        using StreamDefinition = FieldDefinition<FieldId::Stream, Prism::StreamId, FieldValueKind::Unsigned>;
        /** @brief 承载名称字段的类型和编码定义。 */
        using CarrierDefinition =
            FieldDefinition<FieldId::Carrier, std::string_view, FieldValueKind::ShortText,
                            FieldVisibility::HumanVisible, 64U>;
        /** @brief TLS 服务器名称字段的类型和编码定义。 */
        using SniDefinition = FieldDefinition<FieldId::Sni, std::string_view, FieldValueKind::ShortText,
                                              FieldVisibility::HumanVisible, 64U>;
        /** @brief TLS 协商协议字段的类型和编码定义。 */
        using AlpnDefinition = FieldDefinition<FieldId::Alpn, std::string_view, FieldValueKind::ShortText,
                                               FieldVisibility::StructuredOnly, 64U>;
        /** @brief TLS 协议版本字段的类型和编码定义。 */
        using TlsVersionDefinition =
            FieldDefinition<FieldId::TlsVersion, std::string_view, FieldValueKind::ShortText,
                            FieldVisibility::HumanVisible, 64U>;
        /** @brief 处理阶段字段的类型和编码定义。 */
        using StageDefinition = FieldDefinition<FieldId::Stage, std::string_view, FieldValueKind::ShortText,
                                                FieldVisibility::StructuredOnly, 64U>;
        /** @brief 阶段状态字段的类型和编码定义。 */
        using StatusDefinition = FieldDefinition<FieldId::Status, std::string_view, FieldValueKind::ShortText,
                                                 FieldVisibility::StructuredOnly, 64U>;
        /** @brief 领域错误码名称字段的类型和编码定义。 */
        using FaultCodeDefinition =
            FieldDefinition<FieldId::FaultCode, std::string_view, FieldValueKind::ShortText,
                            FieldVisibility::StructuredOnly, 64U>;
        /** @brief 原生错误文本字段的类型和编码定义。 */
        using NativeErrorDefinition =
            FieldDefinition<FieldId::NativeError, std::string_view, FieldValueKind::BoundedText,
                            FieldVisibility::StructuredOnly, 256U, true>;
        /** @brief 操作耗时字段的类型和编码定义。 */
        using ElapsedMsDefinition =
            FieldDefinition<FieldId::ElapsedMs, std::uint64_t, FieldValueKind::Unsigned>;

        /** @brief 工作线程身份字段的类型化键。 */
        inline constexpr FieldKey<WorkerDefinition> Worker{};
        /** @brief 会话身份字段的类型化键。 */
        inline constexpr FieldKey<SessionDefinition> Session{};
        /** @brief 请求或操作关联身份字段的类型化键。 */
        inline constexpr FieldKey<CorrelationDefinition> Correlation{};
        /** @brief 进程身份字段的类型化键。 */
        inline constexpr FieldKey<ProcessDefinition> Process{};
        /** @brief 配置代次字段的类型化键。 */
        inline constexpr FieldKey<GenerationDefinition> Generation{};
        /** @brief 生命周期任务身份字段的类型化键。 */
        inline constexpr FieldKey<TaskDefinition> Task{};
        /** @brief 管理操作身份字段的类型化键。 */
        inline constexpr FieldKey<OperationDefinition> Operation{};
        /** @brief 协议名称字段的类型化键。 */
        inline constexpr FieldKey<ProtocolDefinition> Protocol{};
        /** @brief 路由标识字段的类型化键。 */
        inline constexpr FieldKey<RouteDefinition> Route{};
        /** @brief 多路复用流身份字段的类型化键。 */
        inline constexpr FieldKey<StreamDefinition> Stream{};
        /** @brief 承载名称字段的类型化键。 */
        inline constexpr FieldKey<CarrierDefinition> Carrier{};
        /** @brief TLS 服务器名称字段的类型化键。 */
        inline constexpr FieldKey<SniDefinition> Sni{};
        /** @brief TLS 协商协议字段的类型化键。 */
        inline constexpr FieldKey<AlpnDefinition> Alpn{};
        /** @brief TLS 协议版本字段的类型化键。 */
        inline constexpr FieldKey<TlsVersionDefinition> TlsVersion{};
        /** @brief 处理阶段字段的类型化键。 */
        inline constexpr FieldKey<StageDefinition> Stage{};
        /** @brief 阶段状态字段的类型化键。 */
        inline constexpr FieldKey<StatusDefinition> Status{};
        /** @brief 领域错误码名称字段的类型化键。 */
        inline constexpr FieldKey<FaultCodeDefinition> FaultCode{};
        /** @brief 原生错误文本字段的类型化键。 */
        inline constexpr FieldKey<NativeErrorDefinition> NativeError{};
        /** @brief 操作耗时字段的类型化键。 */
        inline constexpr FieldKey<ElapsedMsDefinition> ElapsedMs{};
    } // namespace Fields

} // namespace Prism::Diagnose
