add_library(ExperimentalSchedulerSupport INTERFACE)
target_sources(ExperimentalSchedulerSupport INTERFACE
    Core/Types.hpp
    Core/Scheduler.hpp
    Detail/FixedTable.hpp
    Policy/FairSched.hpp
    Policy/PrioSched.hpp
)
add_subdirectory(Core)
