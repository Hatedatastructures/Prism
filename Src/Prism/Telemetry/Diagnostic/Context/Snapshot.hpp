/** @file Snapshot.hpp
 * @brief 异步提交边界使用的固定拥有型上下文快照。
 */
#pragma once
#include <Prism/Infra/Text/View.hpp>
#include <Prism/Telemetry/Diagnostic/LogContext.hpp>
#include <Prism/Telemetry/Diagnostic/Sink/LogRecord.hpp>

#include <cstddef>
#include <string>
#include <utility>

namespace Prism::Diagnose::Detail
{
    /** @brief 队列槽直接拥有全部字段，不 pin 业务 Session 或长期上下文。 */
    class CtxSnap final
    {
    public:
        /**
         * @brief 清空旧快照并同步复制有效字段。
         * @param Context 调用期间借用的上下文；返回后无需保活。
         * @param Mode 当前渲染模式；CompactHuman 仅复制前缀以省去大槽拷贝。
         * @return 上下文有效且复制完成时为 true；上下文失败时为 false，快照保持清空。
         */
        [[nodiscard]] auto Capture(const LogContext& Context,
            const RenderMode Mode = RenderMode::Structured) noexcept
            -> bool
        {
            if (Context.Failed())
            {
                Value_.Prefix = {};
                Value_.Count = 0U;
                return false;
            }
            if (Mode == RenderMode::CompactHuman)
            {
                Value_.Count = 0U;
                if (Context.Auxiliary_)
                {
                    Value_.Prefix = Context.Auxiliary_.Get().Prefix;
                }
                else
                {
                    Value_.Prefix = {};
                }
                return true;
            }
            Value_ = {};
            if (Context.Auxiliary_)
            {
                Value_ = Context.Auxiliary_.Get();
                Value_.Rebind();
            }
            for (std::size_t Index = 0U; Index < Context.InlineCount_; ++Index)
            {
                Value_.Set(Context.Inline_[Index]);
            }
            return true;
        }

        /**
         * @brief 解析选中字段并创建拥有型渲染值。
         * @param Mode 输出渲染模式；CompactHuman 仅复制前缀。
         * @param Selection 人类可读模式下的 Worker、Session、Correlation 和 Stream 选择。
         * @return 拥有前缀和已选字段的渲染上下文。
         */
        [[nodiscard]] auto Decode(const RenderMode Mode, const Text::TraceFlags& Selection) const
            -> CapturedContext
        {
            CapturedContext Result;
            Result.Mode = Mode;
            Result.Prefix = Value_.Prefix;
            if (Mode == RenderMode::CompactHuman)
            {
                return Result;
            }
            Result.Fields.reserve(FieldTable::Count);
            for (const auto& Descriptor : FieldTable::Descriptors())
            {
                if (!Selected(Descriptor, Mode, Selection))
                {
                    continue;
                }
                if (Descriptor.ContextIdentity)
                {
                    if (Mode != RenderMode::Structured)
                    {
                        AddIdentity(Result, Descriptor.Id);
                    }
                    continue;
                }
                for (std::size_t Index = 0U; Index < Value_.Count; ++Index)
                {
                    const auto& Binding = Value_.Overflow[Index];
                    if (Binding.Id == Descriptor.Id)
                    {
                        Result.Fields.push_back(DecodeField(Binding));
                        break;
                    }
                }
            }
            return Result;
        }

    private:
        /**
         * @brief 判断描述符在当前渲染模式下是否选中。
         * @param Descriptor 调用期间借用的字段描述符。
         * @param Mode 当前渲染模式。
         * @param Selection 人类可读模式下的 Worker、Session、Correlation 和 Stream 选择。
         * @return Structured 模式、对应开关开启或其他字段可见时为 true，否则为 false。
         */
        [[nodiscard]] static auto Selected(const FieldDescriptor& Descriptor, const RenderMode Mode,
            const Text::TraceFlags& Selection) noexcept
            -> bool
        {
            if (Mode == RenderMode::Structured)
            {
                return true;
            }
            if (Descriptor.Id == FieldId::Worker)
            {
                return Selection.IncludeWorker;
            }
            if (Descriptor.Id == FieldId::Session)
            {
                return Selection.IncludeSession;
            }
            if (Descriptor.Id == FieldId::Correlation)
            {
                return Selection.IncludeCorrelation;
            }
            if (Descriptor.Id == FieldId::Stream)
            {
                return Selection.IncludeStream;
            }
            return Descriptor.Visibility == FieldVisibility::HumanVisible;
        }

        /**
         * @brief 若前缀中存在指定身份则追加解析字段。
         * @param Result 接收字段的上下文。
         * @param Id 身份字段，调用方仅传入 Worker 或 Session。
         */
        auto AddIdentity(CapturedContext& Result, const FieldId Id) const
            -> void
        {
            CapturedField Field;
            Field.Id = Id;
            if (Id == FieldId::Worker)
            {
                const auto Value = Value_.Prefix.Worker();
                if (!Value)
                {
                    return;
                }
                Field.Unsigned = Value->Value();
            }
            else
            {
                const auto Value = Value_.Prefix.Session();
                if (!Value)
                {
                    return;
                }
                Field.Unsigned = Value->Value();
            }
            Result.Fields.push_back(std::move(Field));
        }

        /**
         * @brief 将快照字段复制为拥有型渲染字段。
         * @param Binding 调用期间借用的字段绑定。
         * @return 按字段类别复制值及截断状态后的结果。
         */
        [[nodiscard]] static auto DecodeField(const FieldBinding& Binding)
            -> CapturedField
        {
            CapturedField Result;
            Result.Id = Binding.Id;
            Result.Kind = Binding.Kind;
            Result.Truncated = Binding.Truncated;
            if (IsTextFieldKind(Binding.Kind))
            {
                Result.Text = std::string(Binding.Payload.Text);
            }
            else if (Binding.Kind == FieldValueKind::Boolean)
            {
                Result.Boolean = Binding.Payload.Boolean;
            }
            else
            {
                Result.Unsigned = Binding.Payload.Unsigned;
            }
            return Result;
        }

        /** @brief 拥有已捕获上下文字段和身份前缀的固定存储。 */
        CtxStore Value_{};
    };
} // namespace Prism::Diagnose::Detail
