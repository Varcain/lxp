# Replay sensor samples

Run a C program in QEMU with a recording as `/input`. The standalone
demo returns EOF immediately on stdin. For live UART input, see the
Console section of [Port ownership](port-ownership.md).

Follow the [QEMU setup](../ports/qemu-mps2/README.md) through
`bash fetch-deps.sh`. You can skip M1 and M3. You need Bash, `cpio`,
`arm-none-eabi-gcc` for the firmware and a separate
[Linux FDPIC compiler](guest-c.md) for the guest.

Run this block in Bash from `ports/qemu-mps2` after setting the
`FDCC` path below. Keep the temporary directory outside `build/`.

```bash
work=$(mktemp -d) && (
set -e
FDCC=/path/to/buildroot/output/host/bin/arm-buildroot-uclinuxfdpiceabi-gcc
cat > "$work/demo.c" <<'EOF'
#include <stdio.h>

int main(void)
{
	FILE *input = fopen("/input", "r");
	if (!input)
		return 1;
	int temperature;
	while (fscanf(input, "%d", &temperature) == 1)
		printf("Temperature: %d C\n", temperature);
	fclose(input);
	return 0;
}
EOF
"$FDCC" -mfdpic -Os "$work/demo.c" -o "$work/app"
printf 'Samples and logs in %s\n' "$work"
printf '%s\n' 21 24 > "$work/warm.txt"
bash replay.sh "$work/app" "$work/warm.txt" 'Temperature: 21 C' 'Temperature: 24 C'
)
```

`PASS: replay matched all lines` means QEMU exited cleanly and every
line matched in order. Set `TIMEOUT=120` to extend the 30-second limit.

## Input

Replay adds no delays. Use recorded timestamps for sample intervals and
[`CLOCK_MONOTONIC`](guest-c.md) for execution time.

The loop skips whitespace and stops at invalid input. For one integer
per line, read complete lines with `fgets` and check
`sscanf(line, "%d %c", &temperature, &extra) == 1` with `char extra`
and values in `int` range. For binary data use `"rb"` and `fread`.

The entire uncompressed `newc` archive must fit in 12 MiB, including
`/input`, `/bin/app`, loader, libc and archive overhead.

## Capture and compare

For guest or input changes only, `REUSE_APP=1` trusts `build/app.elf`
without checking for changes. Omit it after another demo or changes
to firmware, configuration or tools. In the same shell, capture output
without checks or a success verdict, then compare using Bash 4+.

```bash
printf '%s\n' 0 -3 > "$work/cold.txt"
REUSE_APP=1 bash replay.sh --capture "$work/app" "$work/cold.txt"
printf '%s\n' 'Temperature: 0 C' 'Temperature: -3 C' > "$work/cold.expected" &&
mapfile -t expected < "$work/cold.expected" &&
REUSE_APP=1 bash replay.sh "$work/app" "$work/cold.txt" "${expected[@]}"
```

Pass one argument per expected line, within the host command-line limit.
The first must be nonempty. For a quiet monitor, print a count at EOF
and expect only that line, for example `Processed 4 samples`.

- If the runner fails or the first expected line appears nowhere,
  replay prints the transcript and tries to save it beside the sample
  as `INPUT.failed.log`. It preserves any previous `INPUT.log`.
- On runner success, replay replaces `INPUT.log` even for silent capture
  or a subsequent full comparison mismatch. A mismatch prints a diff
  and fails. The last failure transcript remains.
- Guest exit 7 propagates through QEMU and replay. Check the transcript
  to distinguish a guest error from other failures with the same status.
  For `BUILD FAILED`, check `build.log`.

`build/app.log` holds raw QEMU output after launch but can be stale if the build fails.
