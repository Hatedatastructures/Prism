/** @file LogContext.hpp
 * @brief 有界的不可变观察上下文与四槽调用期借用，常规派生走静态池。
 */
#pragma once
#include <Prism/Telemetry/Diagnostic/Context/Epoch.hpp>
#include <Prism/Telemetry/Diagnostic/Context/Storage.hpp>
#include <Prism/Telemetry/Diagnostic/Format/Field.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <string_view>
#include <type_traits>
#include <utility>

namespace Prism::Diagnose
{
    namespace Detail
    {
        class CtxDecoder;
        class CtxSnap;
    } // namespace Detail

    /**
     * @brief 不可变、值语义诊断上下文。
     * @details 长期槽由最后一个持有者释放，无执行器依赖。
     */
    class LogContext final
    {
    public:
        /**
         * @brief 创建没有字段和渲染代次的空上下文。
         * @return 空上下文值。
         */
        [[nodiscard]] static auto Empty() noexcept
            -> LogContext
        {
            return {};
        }

        /**
         * @brief 派生绑定指定渲染代次的上下文。
         * @param Epoch 要按值接收的代次 pin，可为空。
         * @return 绑定新代次的上下文副本，原有字段借用关系保持不变。
         */
        [[nodiscard]] auto WithRenderEpoch(RenderEpochPin Epoch) const noexcept
            -> LogContext
        {
            auto Result = *this;
            Result.Epoch_ = std::move(Epoch);
            return Result;
        }

        /**
         * @brief 获取上下文持有的渲染代次 pin。
         * @return 对象内部的 pin 引用；未绑定时为空，对象销毁后引用失效。
         */
        [[nodiscard]] auto RenderEpoch() const noexcept
            -> const RenderEpochPin&
        {
            return Epoch_;
        }

        /**
         * @brief 派生独立长期上下文；同一字段只保留当前值。
         * @tparam Definition 字段定义类型。
         * @tparam Value 输入值类型。
         * @param Key 字段键。
         * @param Input 字段值；派生成功时文本在返回前复制。
         * @return 派生上下文；池不可用时处于 Failed 状态，通过过滤后捕获会失败，不改变业务结果。
         * @note 派生失败时保留原有字段的借用关系。
         */
        template <typename Definition, typename Value>
            requires FieldValueCompatible<FieldKey<Definition>, Value>
        [[nodiscard]] auto With(const FieldKey<Definition> Key, Value&& Input) const noexcept
            -> LogContext
        {
            static_assert(static_cast<std::size_t>(Definition::Id) < FieldTable::Count);
            static_assert(Definition::MaxLength <= Detail::CtxStore::TextBytes);
            auto Result = *this;
            if (Failed_)
            {
                return Result;
            }
            auto Storage = Auxiliary_.Clone();
            if (!Storage)
            {
                Result.Failed_ = true;
                return Result;
            }
            if constexpr (Definition::ContextIdentity)
            {
                const auto Id = Detail::ToUnsigned(Input);
                if constexpr (Definition::Id == FieldId::Worker)
                {
                    Storage->Prefix = Storage->Prefix.WithWorker(Prism::WorkerId{Id});
                }
                else
                {
                    Storage->Prefix = Storage->Prefix.WithSession(Prism::SessionId{Id});
                }
            }
            else
            {
                Storage->Set(MakeBinding(Key, std::forward<Value>(Input)));
            }
            Result.Auxiliary_ = std::move(Storage);
            return Result;
        }

        /**
         * @brief 长期槽未能取得时为 true；保持观察失败与业务失败分离。
         * @return 此上下文记录了长期槽取得失败时为 true，否则为 false。
         */
        [[nodiscard]] auto Failed() const noexcept
            -> bool
        {
            return Failed_;
        }

        /**
         * @brief 读取实际已设置的 worker 身份，未设置不生成默认零身份。
         * @return 已设置时返回 worker 标识，否则返回空值。
         */
        [[nodiscard]] auto WorkerId() const noexcept
            -> std::optional<Prism::WorkerId>
        {
            if (Auxiliary_)
            {
                return Auxiliary_->Prefix.Worker();
            }
            return {};
        }

        /**
         * @brief 读取实际已设置的 session 身份。
         * @return 已设置时返回 session 标识，否则返回空值。
         */
        [[nodiscard]] auto SessionId() const noexcept
            -> std::optional<Prism::SessionId>
        {
            if (Auxiliary_)
            {
                return Auxiliary_->Prefix.Session();
            }
            return {};
        }

    private:
        friend class Detail::CtxDecoder;
        friend class Detail::CtxSnap;

        /**
         * @brief 将字段键和值转为内部字段绑定。
         * @tparam Definition 字段定义类型。
         * @tparam Value 输入值类型。
         * @param Key 指定字段身份的键。
         * @param Input 要绑定的值；文本由返回值借用，使用期间须保持有效。
         * @return 保存字段身份、类别和值的绑定。
         */
        template <typename Definition, typename Value>
        [[nodiscard]] static auto MakeBinding(const FieldKey<Definition> Key, Value&& Input) noexcept
            -> Detail::FieldBinding
        {
            Detail::FieldBinding Result;
            Result.Id = Key.Id;
            Result.Kind = Definition::Kind;
            if constexpr (IsTextFieldKind(Definition::Kind))
            {
                Result.Payload.Text = Text::BorrowView(Input);
                Result.BorrowedText = true;
            }
            else if constexpr (Definition::Kind == FieldValueKind::Boolean)
            {
                Result.Payload.Boolean = static_cast<bool>(Input);
            }
            else
            {
                Result.Payload.Unsigned = Detail::ToUnsigned(Input);
            }
            return Result;
        }

        /** @brief 共享持有的长期字段和固定前缀存储。 */
        Detail::ContextOwner Auxiliary_{};
        /** @brief 上下文持有的渲染代次 pin，可为空。 */
        RenderEpochPin Epoch_{};
        /** @brief 是否曾因长期上下文槽不可用而派生失败。 */
        bool Failed_{false};
    };

    static_assert(sizeof(LogContext) <= 128U);
} // namespace Prism::Diagnose
