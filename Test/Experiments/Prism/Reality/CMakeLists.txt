add_library(ExperimentalRealitySessionSupport INTERFACE)
target_sources(ExperimentalRealitySessionSupport INTERFACE
    Channel/IdChannel.hpp
    Session/IdSupport.hpp
    Session/IdTool.hpp
    Session/IdFactory.hpp
)
add_subdirectory(Channel)
add_subdirectory(Session)
