/**
 * @file TransportDomain.hpp
 * @brief 在移交载体前固定真实 executor 与完成源。
 */
#pragma once
#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/asio/any_io_executor.hpp>

#include <expected>
#include <memory>

namespace Prism::Runtime
{
    /**
     * @brief 在移交载体前记录真实执行器和完成源。
     * @details 缺少 Activity 时不能证明 I/O 完成。
     * @note 调用方须提供载体原执行器，且不得传入已移动的 Domain。
     */
    class TransportDomain final
    {
    public:
        /**
         * @brief 冷验证真实执行域；失败尚未接管任何载体，输入 owner 仍归生产方。
         * @param Executor 载体的真实执行器，不得为空。
         * @param Activity 按值接收的可选完成源；非空时其执行器必须与 Executor 相同，成功后由结果共享持有。
         * @return 成功返回执行域；执行器无效或不匹配时返回 InvalidArgument。
         * @note 读取 Activity 执行器时抛出的异常不会在此转换。
         */
        [[nodiscard]] static auto Create(boost::asio::any_io_executor Executor,
            std::shared_ptr<Prism::Contract::TransportAction> Activity)
            -> std::expected<TransportDomain, Prism::Fault::Failure>;

        /**
         * @brief 复制已固定的真实 executor，原 context 由安装后的资源槽 pin。
         * @return 创建时验证的执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> boost::asio::any_io_executor
        {
            return Executor_;
        }

        /**
         * @brief 共享实际完成源；空值明确表示尚未接入 M12/协议真实 completion。
         * @return 创建时保存的完成源；未提供时为空。
         */
        [[nodiscard]] auto Activity() const
            -> std::shared_ptr<Prism::Contract::TransportAction>
        {
            return Activity_;
        }

    private:
        /**
         * @brief 保存验证后的执行器和可选完成源。
         * @param Executor 已验证的载体执行器。
         * @param Activity 与执行器匹配的完成源；可为空。
         */
        TransportDomain(boost::asio::any_io_executor Executor,
            std::shared_ptr<Prism::Contract::TransportAction> Activity);
        /** @brief 载体原执行器。 */
        boost::asio::any_io_executor Executor_;
        /** @brief 载体完成源的共享句柄；未提供时为空。 */
        std::shared_ptr<Prism::Contract::TransportAction> Activity_;
    };
} // namespace Prism::Runtime
