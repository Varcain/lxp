# Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Host unit-test build (cmocka). Enabled from the top-level CMakeLists with
# -DLXP_BUILD_TESTS=ON. The suites drive lxp_syscall() directly on the host, so the
# module's OS-agnostic TUs are compiled in WITHOUT the coordinator (src/lxp_run.c);
# tests/stub_lnx_run.c supplies the run-loop hooks (clock + no-op cache/flush).

# ---- cmocka via FetchContent (git clone at configure time; no system dep) --------
include(FetchContent)
FetchContent_Declare(
  cmocka
  GIT_REPOSITORY https://gitlab.com/cmocka/cmocka.git
  GIT_TAG        cmocka-1.1.7
  GIT_SHALLOW    TRUE
)
set(WITH_EXAMPLES OFF CACHE BOOL "" FORCE)
set(UNIT_TESTING ON CACHE BOOL "" FORCE) # builds cmocka-static; also registers cmocka's own
FetchContent_MakeAvailable(cmocka) #   self-tests in CTest — select ours with `ctest -L lxp`.

set(LXP_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/..")
include("${LXP_ROOT}/cmake/lxp_sources.cmake")

# Module TUs the suites exercise. NOT src/lxp_run.c (the coordinator) — its OS-service
# hooks come from tests/stub_lnx_run.c instead.
# Use the canonical non-coordinator group so host coverage cannot drift from the
# firmware inventory; coordinator policy has its own target below.
set(LXP_TEST_MODULE_SRC ${LXP_NON_COORDINATOR_SOURCES})

add_executable(lxp_test_stub
  ${LXP_TEST_MODULE_SRC}
  "${LXP_POSIX_PORT_SOURCE}"  # g_lxp_net_ops over BSD sockets + netif
  "${LXP_ROOT}/src/lxp_signal.c"  # frame delivery, against test_signal.c's coordinator stubs
  "${CMAKE_CURRENT_SOURCE_DIR}/stub_lnx_run.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/stub_main.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_arena.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_errno.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_cortex_m.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_loader.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_loader_fdpic.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_rt_metrics.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_fs.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_overflow.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_signal.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_linux_syscall.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_syscall_conformance.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_linux_dev.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_linux_net.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_linux_netfs.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_linux_hostfs.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_linux_pty.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_path_routing.c"
)

target_include_directories(lxp_test_stub PRIVATE
  "${LXP_ROOT}/include"
  "${LXP_ROOT}/src"
  "${cmocka_SOURCE_DIR}/include"
)

# Feature gates for the TUs under test (value-based, matching the module's #if LXP_ENABLE_X).
target_compile_definitions(lxp_test_stub PRIVATE LXP_RESOURCE_POOL_COUNT=64)
lxp_feature_definitions(lxp_test_stub PRIVATE
  DEV BLOCK PTY NET NETFS NETFS_EXEC FS DEV_FB DEV_DMA2D DEV_INPUT TOUCH FPU_CONTEXT
  RT_METRICS)
# A small dynamic pool and a program arena above the 512 KiB default pool, so
# test_arena checks that the mapping table follows the larger arena. Only
# test_arena and the pool-class tests in test_cortex_m read these sizes in this binary.
target_compile_definitions(lxp_test_stub PRIVATE
  LXP_DYN_POOL_SIZE=0x10000u LXP_PROG_ARENA_SIZE=0x200000u)

target_link_libraries(lxp_test_stub PRIVATE cmocka-static pthread rt m)

# The module TUs + port + suites must build warning-clean (the cmocka dependency,
# fetched separately, is not held to this).
target_compile_options(lxp_test_stub PRIVATE -Wall -Wextra -Werror)

add_test(NAME lxp_unit COMMAND lxp_test_stub)
add_test(NAME lxp_guest_memory_boundary
  COMMAND sh "${LXP_ROOT}/scripts/check-guest-memory.sh")
add_test(NAME lxp_guest_memory_patterns
  COMMAND sh "${LXP_ROOT}/scripts/check-guest-memory.sh" --self-test)
add_test(NAME lxp_unit_config_contract
  COMMAND sh "${LXP_ROOT}/scripts/check-config-contract.sh"
          "${CMAKE_C_COMPILER}" "${CMAKE_COMMAND}")
add_test(NAME lxp_unit_header_contract
  COMMAND sh "${LXP_ROOT}/scripts/check-header-contract.sh"
          "${CMAKE_C_COMPILER}")

# ---- asynchronous provider completion gate ----------------------------------
add_executable(lxp_async_gate_test
  "${LXP_ROOT}/src/lxp_async_gate.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_async_gate.c"
)
target_include_directories(lxp_async_gate_test PRIVATE
  "${LXP_ROOT}/include"
  "${cmocka_SOURCE_DIR}/include"
)
target_compile_options(lxp_async_gate_test PRIVATE -Wall -Wextra -Werror)
target_link_libraries(lxp_async_gate_test PRIVATE cmocka-static)
add_test(NAME lxp_unit_async_gate COMMAND lxp_async_gate_test)

# ---- immutable host/bootstrap facade ------------------------------------------
# A focused lxp_run substitute captures composition without starting a guest;
# lxp_coord_test below continues to exercise the real coordinator entry.
add_executable(lxp_host_test
  "${LXP_ROOT}/src/lxp_bootstrap.c"
  "${LXP_ROOT}/src/lxp_host.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_host.c"
)
target_include_directories(lxp_host_test PRIVATE
  "${LXP_ROOT}/include"
  "${LXP_ROOT}/src"
  "${cmocka_SOURCE_DIR}/include"
)
target_compile_options(lxp_host_test PRIVATE -Wall -Wextra -Werror)
lxp_feature_definitions(lxp_host_test PRIVATE NET NETFS LATENCY)
target_link_libraries(lxp_host_test PRIVATE cmocka-static)
add_test(NAME lxp_unit_host COMMAND lxp_host_test)

# ---- coordinator (src/lxp_run.c) unit tests -------------------------------------
# The coordinator is deliberately absent from lxp_test_stub above: the OS-service
# symbols it defines would clash with tests/stub_lnx_run.c. This dedicated binary
# tests its process-bookkeeping state machine on the host. The real
# coordinator is linked as a production translation unit; a test-only fixture
# bridge exposes the white-box state required by the protocol suite.
add_executable(lxp_coord_test
  ${LXP_TEST_MODULE_SRC}
  ${LXP_COORDINATOR_SOURCES}
  "${LXP_POSIX_PORT_SOURCE}"
  "${CMAKE_CURRENT_SOURCE_DIR}/coord_main.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/framework/lxp_coord_fixture.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/framework/lxp_mock_engine.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_coord_lifecycle.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_coord_fork_exec.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_coord_signal.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_coord_futex.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_coord_console.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_coord_diag.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_coord_run.c"
)
target_include_directories(lxp_coord_test PRIVATE
  "${LXP_ROOT}/include"
  "${LXP_ROOT}/src"
  "${cmocka_SOURCE_DIR}/include"
)
# Full coordinator-facing feature set: the protocol suite crosses deferred
# lifecycle work with socket/netfs waits and verifies that the same state
# machine remains valid when optional subsystems are compiled in.
target_compile_options(lxp_coord_test PRIVATE -Wall -Wextra -Werror)
target_compile_definitions(lxp_coord_test PRIVATE
  LXP_RESOURCE_POOL_COUNT=64
  LXP_TEST_FAILPOINTS=1
)
lxp_feature_definitions(lxp_coord_test PRIVATE DEV NET NETFS NETFS_EXEC FS PTY FPU_CONTEXT)
target_link_libraries(lxp_coord_test PRIVATE cmocka-static pthread rt m)
add_test(NAME lxp_unit_coord COMMAND lxp_coord_test)

# ---- networking off -------------------------------------------------------------
# poll/select readiness and waiting must not depend on the socket layer: the same
# module sources built with LXP_ENABLE_NET=0 and ptys on.
add_executable(lxp_nonet_test
  ${LXP_TEST_MODULE_SRC}
  "${CMAKE_CURRENT_SOURCE_DIR}/stub_lnx_run.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/suites/test_poll_nonet.c"
)
target_include_directories(lxp_nonet_test PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}"
  "${LXP_ROOT}/include"
  "${LXP_ROOT}/src"
  "${cmocka_SOURCE_DIR}/include"
)
target_compile_definitions(lxp_nonet_test PRIVATE LXP_RESOURCE_POOL_COUNT=64)
lxp_feature_definitions(lxp_nonet_test PRIVATE PTY)
target_compile_options(lxp_nonet_test PRIVATE -Wall -Wextra -Werror)
target_link_libraries(lxp_nonet_test PRIVATE cmocka-static pthread rt m)
add_test(NAME lxp_unit_nonet COMMAND lxp_nonet_test)

# ---- suite-wide settings ---------------------------------------------------------
# One target builds every test executable: `cmake --build build --target lxp_tests`.
add_custom_target(lxp_tests
  DEPENDS lxp_test_stub lxp_async_gate_test lxp_host_test lxp_coord_test lxp_nonet_test)

# Opt-in ASan+UBSan (-DLXP_SANITIZE=ON) for every test executable, so the CI
# sanitizer job covers the same binaries as the plain host job.
option(LXP_SANITIZE "Build the host tests with AddressSanitizer + UBSan" OFF)
if(LXP_SANITIZE)
  foreach(target lxp_test_stub lxp_async_gate_test lxp_host_test lxp_coord_test
                 lxp_nonet_test)
    target_compile_options(${target} PRIVATE
      -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
    target_link_options(${target} PRIVATE -fsanitize=address,undefined)
  endforeach()
endif()

# Label every lxp test so `ctest -L lxp` selects exactly this suite; cmocka's own
# self-tests are registered in the same CTest tree (UNIT_TESTING above).
set_tests_properties(
  lxp_unit
  lxp_guest_memory_boundary
  lxp_guest_memory_patterns
  lxp_unit_config_contract
  lxp_unit_header_contract
  lxp_unit_async_gate
  lxp_unit_host
  lxp_unit_coord
  lxp_unit_nonet
  PROPERTIES LABELS lxp)
