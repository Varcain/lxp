# LXP

LXP runs Linux no-mmu FDPIC userspace on Cortex-M microcontrollers
with FreeRTOS, NuttX or Zephyr. Guest programs run directly on the CPU
in unprivileged RTOS tasks. LXP handles their Linux system calls.

## Run BusyBox in QEMU

The Cortex-M7 demo bundles BusyBox, its loader and libc. Install Bash,
Git, GNU coreutils, `arm-none-eabi-gcc` with Newlib Nano and
`qemu-system-arm`. Set `QEMU` if the emulator lives outside `/usr/bin`.

From the repository root, fetch FreeRTOS and run `busybox echo lxp-m3-ok`.

```sh
cd ports/qemu-mps2
bash fetch-deps.sh
M=3 bash run.sh
```

Look for `PASS: lxp-m3-ok` at the end of the log. The demo supplies
predictable random bytes. Use a trustworthy entropy source on hardware.

## Run your own program

- [Run C with libc](docs/guest-c.md) or [replay sensor samples](docs/replay.md).
- [Build a freestanding guest](ports/qemu-mps2/README.md) with `_start` (M1).
- Check [guest limits](docs/guest-limits.md) and [syscall support](docs/syscall-compat.md).
- Port to a board with the [RAM sizing guide](docs/porting.md),
  [FreeRTOS setup](ports/freertos/README.md) and [launch example](docs/port-ownership.md).

## How BusyBox starts without an MMU

BusyBox uses function descriptor position-independent code (FDPIC).
It runs code straight from the archive. Its writable data can live
elsewhere because an FDPIC load map tells `ld.so` where each segment
ended up. These addresses come from one QEMU run.

```mermaid
flowchart TD
    A["BusyBox in CPIO"] --> C["Keep code in PSRAM<br/>0x600000f0"]
    A --> D["Copy data to SRAM<br/>0x20080000"]
    C --> M["LXP builds a load map<br/>Link address → runtime"]
    D --> M
    M -->|"Set MPU permissions"| G["Start ld.so<br/>in a FreeRTOS task"]
    G --> L["Load libc and<br/>enter BusyBox"]
```

LXP builds a separate map for `ld.so`, zeroes uninitialized data (BSS)
and prepares the guest stack. The memory protection unit (MPU) lets
the unprivileged task execute code in the read-only archive. The task
can write to its data and stack but can't execute them.

## When does a system call have to wait?

The guest puts the Linux call number in `r7` and executes `svc #0`.
The CPU enters LXP's trap handler, which can answer `getpid` directly.
It defers `read` to the coordinator even if data is ready. Here the guest
requests one byte from a blocking pipe with a writer still connected.

```mermaid
flowchart TD
    T["LXP trap handler<br/>Check r7"] -->|"getpid()"| F["Return guest PID in r0"]
    T -->|"read(fd, buf, 1)"| P["Save registers<br/>Park reader"]
    P -->|"Wake coordinator"| R["Try pipe read"]
    R -->|"Empty"| W["Record wait<br/>Serve other tasks"]
    W -->|"Retry"| R
    R -->|"Byte ready"| B["Copy byte to buf<br/>Resume with r0 = 1"]
```

[Trace the pipe read in the source](docs/architecture.md).

## Which guest runs next?

In the QEMU scheduler demo (`M=9`), the parent sleeps while two workers
compete at the same FreeRTOS priority. LXP lets one run at a time.
A lower nice value gives a worker more weight (`20 - nice`). With a
10 ms base quantum and a 1 kHz tick, a turn lasts half that weight
in guest ticks, rounded up.

```mermaid
flowchart TD
    A["Worker A runs<br/>nice −20"] -->|"20 guest ticks"| B["LXP selector suspends A<br/>and resumes B"]
    B --> C["Worker B runs<br/>nice +19"]
    C -->|"1 guest tick"| D["LXP selector suspends B<br/>and resumes A"]
    D --> A
```

SysTick charges only the guest running when it samples the CPU. Host
work pauses the count. A waking guest can take over if its weight is
at least as high as the current guest's. A parked or preempted guest
keeps its remaining ticks.

## What can each guest access?

The workers above share RAM through `clone(CLONE_VM)`. In the QEMU pipe
demo (`M=2`), the child shares the parent's RAM until `execve` loads
`/child`. The diagram shows selected MPU mappings from one run after
`execve`. Each address marks the start of a guest's RAM region for data
and stack. Neither guest can execute code in those regions.

```mermaid
flowchart TD
    P["/init running"] --> A["Parent RAM<br/>0x20080000<br/>Read/write only"]
    P --> X["Archive<br/>Read/execute only"]
    P -.->|"FreeRTOS loads<br/>child's MPU settings"| C["/child running"]
    C --> X
    C --> B["Child RAM<br/>0x200c0000<br/>Read/write only"]
```

Accessing the other guest's private RAM or kernel data triggers an MPU
fault. LXP terminates the offending guest with `SIGSEGV`. See the
[QEMU guide](ports/qemu-mps2/README.md) to test isolation in M2.

## Run the host tests

Use a native toolchain with C11 and C++17 support. CMake uses Git to
fetch cmocka during configuration. Run these commands from the repository
root to test system calls and memory allocation without QEMU.

```sh
cmake -S . -B build -DLXP_BUILD_TESTS=ON
cmake --build build --target lxp_tests
ctest --test-dir build -L lxp
```

See the [contributor guide](docs/extending.md) to add a system call.

## License

GPL-3.0-or-later.
