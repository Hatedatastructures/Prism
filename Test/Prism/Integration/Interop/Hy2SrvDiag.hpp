/**
 * @file Hy2SrvDiag.hpp
 * @brief Hysteria2 TCP 服务端的失败结果诊断。
 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>

#include <expected>
#include <optional>

namespace Prism::Testing::Integration::Hysteria2::Interop::ServerDiagnostics
{
    /**
     * @brief 选择读取失败或 EOF 替代错误。
     * @param Failure 待检查的读取错误。
     * @return 原错误失败时返回该错误，否则返回 EOF。
     */
    [[nodiscard]] inline auto SelectReadFailure(const Prism::Fault::Failure &Failure)
        -> Prism::Fault::Failure
    {
        if (Failure.Failed())
        {
            return Failure;
        }
        return Prism::Fault::Failure{Prism::Fault::Code::Eof};
    }

    /** @brief 保存服务端 session 结果的诊断字段。 */
    struct SessionDiagnostics
    {
        /** @brief session 返回的故障码。 */
        Prism::Fault::Code Code{Prism::Fault::Code::Success};
        /** @brief session 原生错误值。 */
        int Native{0};
        /** @brief session 原生错误分类名称。 */
        const char *NativeCategory{"none"};
        /** @brief session 是否成功或按取消完成。 */
        bool Finished{false};
    };

    /**
     * @brief 检查 session 结果并生成打印字段。
     * @param Result 借用至调用返回的 session 结果。
     * @return 包含错误信息及成功或取消状态的诊断字段。
     */
    [[nodiscard]] inline auto InspectSessionResult(
        const std::expected<void, Prism::Fault::Failure> &Result)
        -> SessionDiagnostics
    {
        SessionDiagnostics Diagnostics;
        if (!Result)
        {
            Diagnostics.Code = Result.error().Code;
        }
        if (!Result)
        {
            Diagnostics.Native = Result.error().Native.value();
        }
        if (!Result)
        {
            Diagnostics.NativeCategory = Result.error().Native.category().name();
        }
        Diagnostics.Finished = static_cast<bool>(Result);
        if (!Diagnostics.Finished && !Result &&
            Result.error().Code == Prism::Fault::Code::Canceled)
        {
            Diagnostics.Finished = true;
        }
        return Diagnostics;
    }

    /** @brief 保存写 FIN 失败的诊断字段。 */
    struct WriteFinDiagnostics
    {
        /** @brief 写 FIN 故障码。 */
        int Code{0};
        /** @brief 写 FIN 原生错误值。 */
        int Native{0};
        /** @brief 写 FIN 原生错误分类名称。 */
        const char *NativeCategory{"none"};
    };

    /**
     * @brief 检查可选写 FIN 失败并生成打印字段。
     * @param Failure 借用至调用返回的可选写 FIN 错误。
     * @return 错误存在时包含其值，否则返回零值和 none。
     */
    [[nodiscard]] inline auto InspectWriteFin(
        const std::optional<Prism::Fault::Failure> &Failure)
        -> WriteFinDiagnostics
    {
        WriteFinDiagnostics Diagnostics;
        if (Failure)
        {
            Diagnostics.Code = static_cast<int>(Failure->Code);
        }
        if (Failure)
        {
            Diagnostics.Native = Failure->Native.value();
        }
        if (Failure)
        {
            Diagnostics.NativeCategory = Failure->Native.category().name();
        }
        return Diagnostics;
    }
} // namespace Prism::Testing::Integration::Hysteria2::Interop::ServerDiagnostics
