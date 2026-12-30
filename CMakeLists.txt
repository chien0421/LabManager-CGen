cmake_minimum_required(VERSION 3.20)
project(LabManager VERSION 1.5.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

add_compile_definitions(UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)

if(MSVC)
  add_compile_options(/utf-8 /W4)
endif()

# Thư viện lõi dùng chung (Protocol, UDP Discovery, Registry/Security)
add_library(lm_common STATIC
  common/protocol.cpp
  common/net_discovery.cpp
  common/win_security.cpp
  common/app_catalog.cpp
)
target_include_directories(lm_common PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(lm_common PUBLIC ws2_32 crypt32 advapi32 wininet dnsapi)

# 1. Windows Service chạy ngầm quyền SYSTEM (lab_service.exe)
add_executable(lab_service
  service/lab_service.cpp
)
target_link_libraries(lab_service PRIVATE lm_common wininet winhttp wtsapi32 userenv wlanapi)

# 2. Client Agent chạy trong phiên đăng nhập user HocSinh (lab_agent.exe)
add_executable(lab_agent WIN32
  agent/lab_agent.cpp
  agent/lock_overlay.cpp
  agent/remote_input.cpp
  agent/screen_stream.cpp
  agent/popup_toast.cpp
)
target_link_libraries(lab_agent PRIVATE lm_common gdiplus d3d11 dxgi winhttp iphlpapi)

# 3. Server điều khiển trên máy Giáo viên (lab_server.exe)
add_executable(lab_server
  server/lab_server.cpp
  agent/screen_stream.cpp
)
target_link_libraries(lab_server PRIVATE lm_common gdiplus winhttp)
add_custom_command(TARGET lab_server POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_directory
    "${CMAKE_CURRENT_SOURCE_DIR}/server/web"
    "$<TARGET_FILE_DIR:lab_server>/web"
)
