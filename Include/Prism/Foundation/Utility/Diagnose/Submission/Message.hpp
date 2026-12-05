/** @file Message.hpp
 * @brief 编译期检查的格式描述与无分配拥有型参数快照。
 */
#pragma once
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Utility/Crypto/SecretWipe.hpp>
#include <Prism/Foundation/Utility/Diagnose/FmtLimits.hpp>
#include <Prism/Foundation/Utility/Text/View.hpp>
#include <Prism/Foundation/Utility/Text/Truncate.hpp>

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <format>
#include <iterator>
#include <limits>
#include <locale>
#include <memory>
#include <new>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>

namespace Prism::Diagnose::Detail
{
    /** @brief 格式化参数的值类别。 */
    enum class FormatValueKind : std::uint8_t
    {
        /** @brief 已捕获的文本视图。 */
        Text,
        /** @brief 有符号整数。 */
        Signed,
        /** @brief 无符号整数。 */
        Unsigned,
        /** @brief 浮点数。 */
        Float,
        /** @brief 单个 char 字符。 */
        Character,
        /** @brief 布尔值。 */
        Boolean,
        /** @brief 地址值或未由其他分支识别的值。 */
        Pointer
    };

    /** @brief 从真实快照值同步派生的验证元数据，不作为第二份排队事实。 */
    struct FormatValue final
    {
        /** @brief 决定后续校验如何解释该描述的值类别。 */
        FormatValueKind Kind{FormatValueKind::Pointer};
        /** @brief 无符号整数参数的值。 */
        std::uint64_t Unsigned{0U};
        /** @brief 有符号整数参数的值。 */
        std::int64_t Signed{0};
        /** @brief 文本快照的字节数。 */
        std::size_t TextBytes{0U};
        /** @brief 浮点类型整数部分的保守十进制位数。 */
        std::size_t FloatIntegerDigits{0U};
    };

    /**
     * @brief 从快照值生成格式校验所需的类别和预算元数据。
     * @tparam Value 快照值的类型。
     * @param Input 调用期间借用的快照值。
     * @return 值类别及适用的数值、文本长度或浮点位数描述。
     * @note 未识别的类型保留默认指针类别。
     */
    template <typename Value>
    [[nodiscard]] auto DescribeFormatValue(const Value& Input) noexcept
        -> FormatValue
    {
        FormatValue Result;
        if constexpr (std::is_same_v<Value, std::string_view>)
        {
            Result.Kind = FormatValueKind::Text;
            Result.TextBytes = Input.size();
        }
        else if constexpr (std::is_floating_point_v<Value>)
        {
            Result.Kind = FormatValueKind::Float;
            Result.FloatIntegerDigits =
                static_cast<std::size_t>(std::numeric_limits<Value>::max_exponent10) + 1U;
        }
        else if constexpr (std::is_same_v<Value, bool>)
        {
            Result.Kind = FormatValueKind::Boolean;
        }
        else if constexpr (std::is_same_v<Value, char>)
        {
            Result.Kind = FormatValueKind::Character;
        }
        else if constexpr (std::is_integral_v<Value>)
        {
            if constexpr (std::is_signed_v<Value>)
            {
                Result.Kind = FormatValueKind::Signed;
                Result.Signed = Input;
            }
            else
            {
                Result.Kind = FormatValueKind::Unsigned;
                Result.Unsigned = Input;
            }
        }
        return Result;
    }

    /**
     * @brief 按下标顺序描述元组中的格式参数。
     * @tparam Values 快照元组类型。
     * @tparam Indices 要展开的元组下标。
     * @param Input 调用期间借用的快照元组。
     * @param 2 编译期下标序列。
     * @return 与下标同序的格式值描述数组。
     */
    template <typename Values, std::size_t... Indices>
    [[nodiscard]] auto DescribeFormatValues(const Values& Input, std::index_sequence<Indices...>) noexcept
        -> std::array<FormatValue, sizeof...(Indices)>
    {
        return {DescribeFormatValue(std::get<Indices>(Input))...};
    }

    /**
     * @brief 校验格式及其动态值描述，不执行实际格式化或动态分配。
     * @param Format 编译期检查过的格式文本。
     * @param Values 与快照参数同序的轻量描述。
     * @param Limits 本次提交可消耗的格式扫描预算。
     * @return 格式有效且工作量受限时成功，否则返回精确故障。
     */
    [[nodiscard]] auto ValidateFormat(std::string_view Format, std::span<const FormatValue> Values,
                                      const FmtLimits& Limits) noexcept
        -> Prism::Fault::Failure;

    /** @brief 后台渲染结果；截断是输出事实，不能冒充完整消息。 */
    struct RenderedMessage final
    {
        /** @brief 后台拥有的最多 64 KiB 消息。 */
        std::string Text{};
        /** @brief 格式化结果超过输出预算。 */
        bool Truncated{false};
    };

    /** @brief 有界输出迭代器的共同状态，只在后台线程上使用。 */
    struct FormatOutput final
    {
        /** @brief 借用的输出缓冲，须在迭代器使用期间保持有效。 */
        std::span<char> Storage;
        /** @brief 已保存到输出缓冲的字节数。 */
        std::size_t Written{0U};
        /** @brief 输出超出缓冲容量时置为 true。 */
        bool Truncated{false};
    };

    /** @brief 将格式化字符写入有界缓冲，并记录超出容量的输出。 */
    class FormatIterator final
    {
    public:
        /** @brief 标准输出迭代器要求的距离类型。 */
        using difference_type = std::ptrdiff_t;
        /** @brief 声明该迭代器用于输出。 */
        using iterator_category = std::output_iterator_tag;

        /**
         * @brief 借用有界输出状态创建迭代器。
         * @param Output 输出状态，须在迭代器使用期间保持有效。
         */
        explicit FormatIterator(FormatOutput& Output) noexcept : Output_(&Output)
        {
        }

        /**
         * @brief 取得用于接收字符赋值的迭代器。
         * @return 当前迭代器的引用。
         */
        auto operator*() noexcept
            -> FormatIterator&
        {
            return *this;
        }

        /**
         * @brief 满足前置递增接口；写入位置由字符赋值推进。
         * @return 当前迭代器的引用。
         */
        auto operator++() noexcept
            -> FormatIterator&
        {
            return *this;
        }

        /**
         * @brief 满足后置递增接口；副本仍借用相同输出状态。
         * @param 1 未使用的后置递增占位参数。
         * @return 当前迭代器的副本。
         */
        auto operator++(int) noexcept
            -> FormatIterator
        {
            return *this;
        }

        /**
         * @brief 向缓冲追加一个字符；满时仅标记截断。
         * @param Value 要写入的字符。
         * @return 当前迭代器的引用。
         */
        auto operator=(const char Value) noexcept
            -> FormatIterator&;

    private:
        /** @brief 借用的输出状态，须覆盖本迭代器使用期。 */
        FormatOutput* Output_;
    };

    /**
     * @brief 队列槽内的消息快照，消费完成后由槽重置。
     * @details 不管理取消或执行器。
     */
    class DelayMsg final
    {
    public:
        /** @brief 格式文本和文本参数共享的快照字节容量。 */
        static constexpr std::size_t SnapshotBytes = 8192U;
        /** @brief 按值存放参数元组的字节容量。 */
        static constexpr std::size_t ArgumentBytes = 512U;
        /** @brief 单条格式化消息支持的最大参数个数。 */
        static constexpr std::size_t MaximumArguments = 16U;
        /** @brief 格式化输出缓冲的字节容量。 */
        static constexpr std::size_t RenderBytes = 64U * 1024U;
        /** @brief 构造尚未捕获消息的空快照。 */
        DelayMsg() = default;

        /**
         * @brief 禁止复制消息快照。
         * @param 1 被禁止复制的快照。
         */
        DelayMsg(const DelayMsg&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的快照。
         * @return 此操作已禁用。
         */
        auto operator=(const DelayMsg&)
            -> DelayMsg& = delete;

        /** @brief 擦除已用文本和参数字节并重置槽；不触发分配或参数析构回调。 */
        auto Reset() noexcept
            -> void;

        /**
         * @brief 无分配复制已生成的消息。
         * @param Text 调用期间借用的消息文本。
         * @param Limits 格式与工作量限制。
         * @return 复制成功时无故障；限制无效或消息超出预算时返回相应故障。
         * @note 成功文本保留至下次重置或销毁；失败不会保留本次捕获。
         */
        [[nodiscard]] auto CaptureText(const std::string_view Text, const FmtLimits& Limits) noexcept
            -> Prism::Fault::Failure;

        /**
         * @brief 将编译期已检查的格式与实参复制入当前槽，不截短语义参数。
         * @tparam Args 格式参数类型。
         * @param Format 调用期间借用并复制的格式文本。
         * @param Inputs 调用期间借用的实参；文本复制到槽内，数值和地址按值复制。
         * @param Limits 格式与工作量限制。
         * @return 捕获和校验成功时无故障；参数无效或超出预算时返回相应故障。
         * @note 字符指针及数组须指向有效的 NUL 终止文本；地址值不拥有其指向对象。
         * @note 每次捕获先重置旧快照；捕获或校验失败不会保留本次快照。
         * @note 参数类型、数量或快照尺寸不满足编译期约束时无法编译。
         */
        template <typename... Args>
        [[nodiscard]] auto Capture(const std::format_string<Args...> Format,
                                   const std::tuple<Args&...>& Inputs,
                                   const FmtLimits& Limits) noexcept
            -> Prism::Fault::Failure
        {
            using Values = std::tuple<SnapshotType<Args>...>;
            static_assert(sizeof...(Args) <= MaximumArguments);
            static_assert(sizeof(Values) <= ArgumentBytes);
            static_assert(alignof(Values) <= alignof(std::max_align_t));
            static_assert(std::is_trivially_destructible_v<Values>);
            static_assert(std::is_nothrow_copy_constructible_v<Values>);
            Reset();
            if (!Limits.Valid())
            {
                return {Prism::Fault::Code::InvalidArgument};
            }
            if (!CopyText(Format.get(), Format_))
            {
                return {Prism::Fault::Code::OversizedMsg};
            }
            Values Captured{};
            if (!CaptureArguments(Inputs, Captured, std::index_sequence_for<Args...>{}))
            {
                Reset();
                return {Prism::Fault::Code::OversizedMsg};
            }
            const auto Described = DescribeFormatValues(Captured, std::index_sequence_for<Args...>{});
            const auto Checked = ValidateFormat(Format_, Described, Limits);
            if (Checked.Failed())
            {
                Reset();
                return Checked;
            }
            std::construct_at(reinterpret_cast<Values*>(Arguments_.data()), Captured);
            Render_ = &RenderArguments<Values>;
            return {};
        }

        /**
         * @brief 按快照渲染自有消息；格式化使用 classic locale。
         * @return 消息及截断状态；尚未捕获时返回空消息和未截断状态。
         * @note 格式化或分配异常由调用方处理；生产后台在线程入口收口。
         */
        [[nodiscard]] auto Render() const
            -> RenderedMessage
        {
            if (!Render_)
            {
                return {};
            }
            return Render_(*this);
        }

    private:
        /**
         * @brief 判断参数类型是否支持同步借用文本视图。
         * @tparam Value 要检查的参数类型。
         */
        template <typename Value>
        static constexpr auto IsText = Text::ViewInput<Value>;
        /**
         * @brief 选择参数的快照类型；文本使用视图，其余类型移除引用和限定。
         * @tparam Value 原始参数类型。
         */
        template <typename Value>
        using SnapshotType = std::conditional_t<IsText<Value>, std::string_view, std::remove_cvref_t<Value>>;

        /**
         * @brief 将借用文本复制到剩余槽空间并交付槽内视图。
         * @param Text 调用期间借用的文本。
         * @param[out] Output 成功时接收槽内视图，重置或销毁后失效；失败时不变。
         * @return 空间足够时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CopyText(const std::string_view Text, std::string_view& Output) noexcept
            -> bool;

        /**
         * @brief 捕获一个参数；文本复制到槽内，其他受支持值按值复制。
         * @tparam Input 输入参数类型。
         * @tparam Value 快照目标类型。
         * @param Source 调用期间借用的输入；字符指针及数组须为有效 NUL 终止文本。
         * @param[out] Output 接收快照；文本视图在重置或销毁槽后失效。
         * @return 捕获成功返回 true；文本空间不足时返回 false。
         */
        template <typename Input, typename Value>
        [[nodiscard]] auto CaptureArgument(Input& Source, Value& Output) noexcept
            -> bool
        {
            if constexpr (IsText<Input>)
            {
                return CopyText(Text::BorrowView(Source), Output);
            }
            else
            {
                static_assert(std::is_arithmetic_v<Value> || std::same_as<Value, const void*> ||
                                  std::same_as<Value, void*> || std::same_as<Value, std::nullptr_t>,
                              "诊断参数须为数值、文本或标准地址值；领域类型先显式取稳定值");
                Output = Source;
                return true;
            }
        }

        /**
         * @brief 依次捕获元组中指定位置的全部参数。
         * @tparam Inputs 借用输入的元组类型。
         * @tparam Values 输出快照的元组类型。
         * @tparam Indices 要捕获的元组下标。
         * @param Sources 调用期间借用的输入元组。
         * @param[out] ValuesOutput 接收参数快照的元组。
         * @param 3 编译期下标序列。
         * @return 全部捕获成功返回 true；文本空间不足时返回 false，前项可能已写入。
         */
        template <typename Inputs, typename Values, std::size_t... Indices>
        [[nodiscard]] auto CaptureArguments(Inputs& Sources, Values& ValuesOutput,
                                            std::index_sequence<Indices...>) noexcept
            -> bool
        {
            return (CaptureArgument(std::get<Indices>(Sources), std::get<Indices>(ValuesOutput)) && ...);
        }

        /**
         * @brief 使用捕获的参数和格式文本生成有界消息。
         * @tparam Values 已存入槽的快照元组类型。
         * @param Message 渲染期间借用的消息快照。
         * @return 自有消息及截断标记；格式化或分配异常向调用方传播。
         */
        template <typename Values>
        [[nodiscard]] static auto RenderArguments(const DelayMsg& Message)
            -> RenderedMessage
        {
            const auto& Captured = *std::launder(reinterpret_cast<const Values*>(Message.Arguments_.data()));
            std::array<char, RenderBytes> Storage{};
            FormatOutput Output{Storage};
            std::apply(
                [&](const auto&... Args)
                {
                    std::vformat_to(FormatIterator(Output), std::locale::classic(), Message.Format_,
                                    std::make_format_args(Args...));
                },
                Captured);
            if (Output.Truncated)
            {
                Output.Written = Text::FinishTruncatedUtf8(Storage);
            }
            return {std::string(Storage.data(), Output.Written), Output.Truncated};
        }

        /**
         * @brief 将槽内直接消息复制为自有文本。
         * @param Message 渲染期间借用的消息快照。
         * @return 自有文本及未截断标记；分配异常向调用方传播。
         */
        [[nodiscard]] static auto RenderText(const DelayMsg& Message)
            -> RenderedMessage
        {
            return {std::string(Message.Format_), false};
        }

        /** @brief 按对齐要求存放平凡析构的参数快照元组。 */
        alignas(std::max_align_t) std::array<std::byte, ArgumentBytes> Arguments_{};
        /** @brief 保存格式文本和文本参数的固定槽空间。 */
        std::array<char, SnapshotBytes> Storage_{};
        /** @brief Storage_ 中已使用的字节数。 */
        std::size_t Used_{0U};
        /** @brief 指向槽内格式文本或直接消息的视图；重置后失效。 */
        std::string_view Format_{};
        /**
         * @brief 当前快照的渲染函数。
         * @param Message 调用期间借用的消息快照。
         * @return 自有文本及未截断标记。
         */
        RenderedMessage (*Render_)(const DelayMsg& Message){nullptr};
    };
}
