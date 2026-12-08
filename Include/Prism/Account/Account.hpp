/** @file Account.hpp
 * @brief 唯一账户store、冻结材料/策略和拥有型lease的正式聚合入口。
 */
#pragma once
#include <Prism/Account/Auth/Credential.hpp>
#include <Prism/Account/Auth/CredentialScope.hpp>
#include <Prism/Account/Auth/Lease.hpp>
#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Account/Auth/SecretBuffer.hpp>
#include <Prism/Account/Binding.hpp>
#include <Prism/Account/Failure.hpp>
#include <Prism/Account/Material.hpp>
#include <Prism/Account/Policy/Config.hpp>
#include <Prism/Account/Policy/Policy.hpp>
#include <Prism/Account/Policy/Version.hpp>
#include <Prism/Account/Runtime.hpp>
#include <Prism/Account/Usage/Index.hpp>
#include <Prism/Account/Usage/RateGate.hpp>
#include <Prism/Account/Usage/Store.hpp>
