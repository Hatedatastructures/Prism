/** @file Descriptor.hpp @brief 内建项描述、回调和调用请求。 */
#pragma once

#include <Prism/Application/Composition/Builtin/CapabilitySet.hpp>
#include <Prism/Infra/CancelMode.hpp>
#include <Prism/Infra/Executor/Affinity.hpp>
#include <Prism/Infra/Expected.hpp>
#include <Prism/Infra/Memory/Metrics.hpp>
#include <Prism/Infra/Support/EntityId.hpp>

#include <functional>

namespace Prism::Composition::Builtin
{

    /** @brief 单次 builtin 回调接收的值请求。 */
    struct BuiltinRequest
    {
        /** @brief 当前调用的内建项标识。 */
        Prism::BuiltinId Id{};
        /** @brief 快照所属配置代次。 */
        Prism::GenerationId Generation{};
        /** @brief 快照冻结时具备的能力。 */
        CapabilitySet Capabilities{};
        /** @brief 内建项声明的内存域。 */
        Prism::Memory::Domain MemoryDomain{Prism::Memory::Domain::Request};
        /** @brief 内建项声明的执行器亲和性。 */
        Prism::Executor::Affinity ExecutorAffinity{Prism::Executor::Affinity::Any};
        /** @brief 内建项声明的取消模式。 */
        Prism::Cancellation::Mode CancellationMode{Prism::Cancellation::Mode::None};
    };

    /** @brief 内建项回调请求的别名。 */
    using Request = BuiltinRequest;
    /** @brief 内建项回调选项的别名。 */
    using Options = BuiltinRequest;
    /** @brief 同步借用调用请求至回调返回，并交付执行结果。 */
    using BuiltinCallback = std::function<Prism::Foundation::Expected<void>(const BuiltinRequest&)>;
    /** @brief 内建项回调类型的别名。 */
    using Callback = BuiltinCallback;

    /** @brief 一个静态 builtin 的元数据和无 I/O 回调。 */
    struct BuiltinDescriptor
    {
        /** @brief 内建项种类标识。 */
        Prism::KindId Kind{};
        /** @brief 同一种类内的名称标识。 */
        Prism::NameId Name{};
        /** @brief 注册后提供的能力。 */
        CapabilitySet Provides{};
        /** @brief 注册前必须具备的能力。 */
        CapabilitySet Requires{};
        /** @brief 内建项声明的内存域。 */
        Prism::Memory::Domain MemoryDomain{Prism::Memory::Domain::Global};
        /** @brief 内建项声明的执行器亲和性。 */
        Prism::Executor::Affinity ExecutorAffinity{Prism::Executor::Affinity::Any};
        /** @brief 内建项声明的取消模式。 */
        Prism::Cancellation::Mode CancellationMode{Prism::Cancellation::Mode::None};
        /** @brief 调用该内建项的回调。 */
        BuiltinCallback Callback{};
    };

    /** @brief 内建项描述的别名。 */
    using BuiltinOptions = BuiltinDescriptor;

    /** @brief 快照内的注册项及注册表分配的标识。 */
    struct RegisteredBuiltin
    {
        /** @brief 注册表分配的标识。 */
        Prism::BuiltinId Id{};
        /** @brief 注册时保存的描述。 */
        BuiltinDescriptor Descriptor{};
    };

    /** @brief 选择快照内某个 builtin 的单参数对象。 */
    struct InvocationRequest
    {
        /** @brief 要调用的内建项标识。 */
        Prism::BuiltinId Id{};
    };

} // namespace Prism::Composition::Builtin
