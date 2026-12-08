/**
 * @file Actions.hpp
 * @brief 包退休 owner 的 executor 投递与完成回执动作。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Protocols/Common/Packet/Failure.hpp>

#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <utility>

namespace Prism::Protocols
{
    template <class Wire>
    class DatagramRetire;

    namespace DatagramRetirementDetail
    {
        /** @brief 标识投递给包退休 owner 的控制动作。 */
        enum class DeliveryKind : std::uint8_t
        {
            /** @brief 请求停机，不主动取消运行。 */
            Shutdown,
            /** @brief 请求取消并关闭。 */
            Cancel,
            /** @brief 封止新的操作。 */
            Seal,
            /** @brief 请求退休，并按需重试已关闭时的控制操作。 */
            Retry
        };

        /**
         * @brief 保持退休 owner 存活直至托管动作执行或被 quarantine。
         * @tparam Wire 协议包收发适配类型。
         */
        template <class Wire>
        struct Delivery final
        {
            /** @brief 当前线路的包退休对象类型。 */
            using OwnerType = DatagramRetire<Wire>;

            /** @brief 保持包退休 owner 存活的共享句柄。 */
            std::shared_ptr<OwnerType> Owner;
            /** @brief 要在所属执行域执行的控制动作。 */
            DeliveryKind Kind;
            /** @brief 退休重试时是否重试已关闭状态下的控制操作。 */
            bool RetryControls;
            /** @brief 动作或完成处理器是否已被调用。 */
            bool Invoked{false};
            /** @brief 未执行动作的阻塞失败是否已经记录。 */
            bool FailureRecorded{false};

            /**
             * @brief 持有退休 owner 并保存待投递的控制动作。
             * @param Value 按值持有的退休 owner。
             * @param Action 要执行的控制动作。
             * @param Retry 退休时是否重试控制操作。
             */
            Delivery(std::shared_ptr<OwnerType> Value, DeliveryKind Action, bool Retry)
                : Owner(std::move(Value)), Kind(Action), RetryControls(Retry)
            {
            }

            /**
             * @brief 移交待投递动作及其 owner。
             * @param[in,out] Other 移出 owner 的待投递动作。
             */
            Delivery(Delivery&& Other) noexcept
                : Owner(std::move(Other.Owner)), Kind(Other.Kind), RetryControls(Other.RetryControls),
                  Invoked(Other.Invoked), FailureRecorded(Other.FailureRecorded)
            {
            }

            /**
             * @brief 禁止复制待投递的退休动作。
             * @param 1 不可复制的动作。
             */
            Delivery(const Delivery&) = delete;

            /** @brief 动作未执行且未记录失败时，将退休标记为 Blocked。 */
            ~Delivery()
            {
                if (!Owner || Invoked || FailureRecorded)
                {
                    return;
                }
                Owner->RecordRetirementFailure({Prism::Fault::Code::Blocked});
            }

            /** @brief 动作被隔离且尚未执行时记录 Blocked，避免重复记录。 */
            auto OnQuarantine() noexcept
                -> void
            {
                if (!Owner || Invoked || FailureRecorded)
                {
                    return;
                }
                Owner->RecordRetirementFailure({Prism::Fault::Code::Blocked});
                FailureRecorded = true;
            }

            /** @brief 在所属执行域执行关闭、取消、封止或退休重试动作。 */
            auto operator()()
                -> void
            {
                Invoked = true;
                if (Kind == DeliveryKind::Shutdown)
                {
                    Owner->BeginShutdown(false);
                }
                else if (Kind == DeliveryKind::Cancel)
                {
                    Owner->BeginShutdown(true);
                }
                else if (Kind == DeliveryKind::Seal)
                {
                    Owner->SealOnStrand();
                }
                else
                {
                    const bool WasClosed = Owner->Closed_;
                    Owner->BeginShutdown(false);
                    Owner->RequestRetirementOnStrand(RetryControls && WasClosed);
                }
            }
        };

        /**
         * @brief 保持退休完成 handler 的 owner，并统一处理完成、失败与重试。
         * @tparam Wire 协议包收发适配类型。
         */
        template <class Wire>
        struct Completion final
        {
            /** @brief 当前线路的包退休对象类型。 */
            using OwnerType = DatagramRetire<Wire>;
            /** @brief 退休操作的成功或故障结果。 */
            using Result = std::expected<void, Prism::Fault::Failure>;

            /** @brief 保持包退休 owner 存活的共享句柄。 */
            std::shared_ptr<OwnerType> Owner;
            /** @brief 动作或完成处理器是否已被调用。 */
            bool Invoked{false};

            /**
             * @brief 持有等待退休结果的 owner。
             * @param Value 按值持有的退休 owner。
             */
            explicit Completion(std::shared_ptr<OwnerType> Value) : Owner(std::move(Value))
            {
            }

            /**
             * @brief 移交退休完成处理器及其 owner。
             * @param[in,out] Other 移出 owner 的完成处理器。
             */
            Completion(Completion&& Other) noexcept : Owner(std::move(Other.Owner)), Invoked(Other.Invoked)
            {
            }

            /**
             * @brief 禁止复制退休完成处理器。
             * @param 1 不可复制的处理器。
             */
            Completion(const Completion&) = delete;

            /** @brief 完成处理器未被调用时记录 Blocked 并通知等待者。 */
            ~Completion()
            {
                if (!Owner || Invoked)
                {
                    return;
                }
                Owner->Record({Prism::Fault::Code::Blocked});
                Owner->Notify();
            }

            /**
             * @brief 处理退休结果，完成退休或安排重试并通知等待者。
             * @param Exception 操作抛出的异常；为空时检查结果值。
             * @param Value 退休操作的成功或失败结果。
             */
            auto operator()(std::exception_ptr Exception, Result Value)
                -> void
            {
                Invoked = true;
                Owner->RetirementRunning_ = false;
                if (Exception)
                {
                    Owner->RecordRetirementFailure(DatagramFailure::FromException(Exception));
                }
                else if (!Value && !Owner->Retired_.load(std::memory_order_acquire))
                {
                    Owner->RecordRetirementFailure(Value.error());
                }
                else if (Value)
                {
                    Owner->FinalizeRetirement();
                }
                if (Owner->Retired_.load(std::memory_order_acquire))
                {
                    Owner->Storage_->Collect();
                }
                else
                {
                    Owner->StartRetirement();
                }
                Owner->Notify();
            }
        };
    } // namespace DatagramRetirementDetail
} // namespace Prism::Protocols
