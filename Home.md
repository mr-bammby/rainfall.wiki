# Intro

# Tools


Several standard Linux binary analysis tools are used throughout this exercise.  
This chapter provides a brief explanation of each tool and the flags used during the analysis process.

---

## `readelf`

### Purpose

The `readelf` utility is used to display information about ELF (Executable and Linkable Format) binaries. It is commonly used for inspecting sections, headers, symbols, and raw binary data.

---

### Command Used

```bash
readelf -x .rodata level0
```

---

### Flag Explanation

| Flag | Description |
|---|---|
| `-x` | Displays the hexadecimal dump of a specified section. |
| `.rodata` | Refers to the read-only data section, which typically contains static strings and constants. |

---

### Why It Is Used

The `.rodata` section frequently stores output strings such as:

```text
No !
Access granted
Password:
```

Locating these strings helps identify important execution paths within the binary.

---

## `grep`

### Purpose

The `grep` utility is used to search for matching text patterns within command output or files.

---

### Commands Used

```bash
readelf -x .rodata level0 | grep "No !"
```

```bash
objdump -d level0 | grep 080484a4
```

---

### Common Flags

| Flag | Description |
|---|---|
| `-A<number>` | Displays lines after the match. |
| `-B<number>` | Displays lines before the match. |
| `-i` | Performs case-insensitive matching. |
| `-n` | Displays line numbers. |

---

### Example

```bash
objdump -d level0 | grep 080484a4 -A20 -B20
```

This command displays 20 lines before and after the matching address in order to provide assembly context.

---

## `objdump`

### Purpose

The `objdump` utility is used to display information about object files and executables. It is especially useful for disassembling binaries into assembly instructions.

---

### Command Used

```bash
objdump -d level0
```

---

### Flag Explanation

| Flag | Description |
|---|---|
| `-d` | Disassembles executable sections into assembly code. |

---

### Why It Is Used

Disassembly allows the program logic to be inspected directly.  
Conditional jumps, comparisons, function calls, and hardcoded values can all be identified through assembly analysis.

Typical instructions encountered include:

```asm
cmp eax, 0x1a7
je  0x080484f0
```

In this example:

- `cmp` performs a comparison
- `je` performs a jump if the comparison succeeds

The compared value may represent the expected password or key.

---

## Pipes (`|`)

### Purpose

The pipe operator sends the output of one command directly into another command.

---

### Example

```bash
objdump -d level0 | grep cmp
```

---

### Why It Is Used

Pipes simplify analysis by filtering large outputs and displaying only relevant information.

Without pipes, tools such as `objdump` may generate hundreds or thousands of lines of output.

---

## Context Flags in `grep`

### `-A`

Displays lines **after** the matching result.

Example:

```bash
grep "cmp" -A5
```

Displays 5 lines after each match.

---

### `-B`

Displays lines **before** the matching result.

Example:

```bash
grep "cmp" -B5
```

Displays 5 lines before each match.

---

### Combined Usage

```bash
grep "cmp" -A10 -B10
```

Displays 10 lines before and after the match, providing useful assembly context.

---

### Summary

The following tools are commonly combined during reverse engineering tasks:

| Tool | Primary Usage |
|---|---|
| `readelf` | Inspect ELF sections and binary metadata |
| `objdump` | Disassemble binaries into assembly |
| `grep` | Filter and search output |
| Pipes (`|`) | Chain commands together |

These utilities provide an efficient workflow for identifying strings, locating references, tracing execution flow, and discovering hardcoded values within executables.

## `python -c`

### Purpose

The `python -c` option is used to execute Python code directly from the command line without creating a separate script file.

This technique is commonly used in exploit development to generate binary payloads, shellcode, repeated patterns, and formatted memory addresses.

---

### Flag Explanation

| Component | Description |
|---|---|
| `python -c` | Executes Python code provided as a string argument |
| `"A"*76` | Generates repeated padding characters |
| `"\x44\x84\x04\x08"` | Appends a little-endian encoded memory address |
| `print()` | Outputs the generated payload to standard output |

---

### Why It Is Used

Python provides precise control over binary payload generation.

It is commonly used for:

- generating padding
- formatting addresses
- writing binary data
- constructing exploit strings
- automating payload creation

This is significantly more reliable than manually typing binary payloads.

---

## `cat`

### Purpose

The `cat` utility is traditionally used to display file contents, but in exploit development it is frequently used to keep the standard input stream open after payload delivery.

---

## Why It Is Used

Without `cat`, the input pipe closes immediately after the payload is sent.

If the exploit successfully spawns a shell, the shell would instantly terminate because its standard input stream would already be closed.

Using `cat` keeps the shell interactive after exploitation.

---

## Subshell Execution `(...)`

### Purpose

Parentheses create a subshell environment that allows multiple commands to execute sequentially and combine their output into a single pipe.

---

### Why It Is Used

The subshell ensures:

1. The payload is delivered first
2. The input stream remains open afterward

This creates a stable interactive session for the spawned shell.

---

## Pipes (`|`)

### Purpose

The pipe operator sends the output of one command directly into another command.

---

### Why It Is Used

In exploitation workflows, pipes are used to:

- send payloads into vulnerable programs
- chain commands together
- automate exploit delivery

The exploit payload generated by Python is piped directly into the vulnerable executable.

---

## Binary Payload Encoding

### Little-Endian Format

Because the binaries use the `elf32-i386` architecture, memory addresses must be encoded in little-endian byte order.

Example:

| Address | Encoded Bytes |
|---|---|
| `0x08048444` | `\x44\x84\x04\x08` |

---

### Why It Is Required

x86 processors store multi-byte values in reverse byte order.

If addresses are encoded incorrectly, execution flow will jump to an invalid location and the exploit will fail.

---

## Combined Usage

Example:

```bash
(python -c 'print("A"*76 + "\x44\x84\x04\x08")'; cat) | ./level1
```

---

### Summary

| Component | Purpose |
|---|---|
| `python -c` | Generates the exploit payload |
| `"A"*76` | Fills the buffer until EIP |
| `"\x44\x84\x04\x08"` | Overwrites EIP with target address |
| `; cat` | Keeps the input stream open |
| `(...)` | Executes commands inside a subshell |
| `| ./level1` | Sends payload into the vulnerable executable |

---

#### Exploitation Flow

1. Python generates the payload.
2. The payload is sent into the program.
3. The buffer overflow overwrites EIP.
4. Execution flow is redirected.
5. A shell is spawned.
6. `cat` keeps the shell interactive.

# Levels

* [LEVEL 0](https://github.com/mr-bammby/rainfall/wiki/LEVEL-0)
* [LEVEL 1](https://github.com/mr-bammby/rainfall/wiki/LEVEL-1)
* [LEVEL 2](https://github.com/mr-bammby/rainfall/wiki/LEVEL-2)
* [LEVEL 3](https://github.com/mr-bammby/rainfall/wiki/LEVEL-3)
* [LEVEL 4](https://github.com/mr-bammby/rainfall/wiki/LEVEL-4)
* [LEVEL 5](https://github.com/mr-bammby/rainfall/wiki/LEVEL-5)
* [LEVEL 6](https://github.com/mr-bammby/rainfall/wiki/LEVEL-6)
* [LEVEL 7](https://github.com/mr-bammby/rainfall/wiki/LEVEL-7)
* [LEVEL 8](https://github.com/mr-bammby/rainfall/wiki/LEVEL-8)
* [LEVEL 9](https://github.com/mr-bammby/rainfall/wiki/LEVEL-9)
* [BONUS 0](https://github.com/mr-bammby/rainfall/wiki/BONUS-0)

# Binary-Specific Protection Mechanisms

## Overview

```bash
RELRO           No RELRO
STACK CANARY    No canary found
NX              NX enabled
PIE             No PIE
```

## RELRO (Relocation Read-Only)

RELRO protects the Global Offset Table (GOT).

Without RELRO, an attacker can often:
* * Overwrite GOT entries
* * Redirect function calls

### Example

A function such as:

```C
printf()
```

could be redirected to:

```C
system()
```

This technique is commonly used in format string vulnerabilities, where arbitrary memory writes are possible.

## No Stack Canary

No stack canary is placed between the buffer and the return address.

This means a classical buffer overflow can directly overwrite the return address without detection.

### Example

```C
char buf[64];
gets(buf);
```

If more than 64 bytes are written, the stack layout becomes:

```
Buffer
Saved EBP
Return Address
```

Without a stack canary, no integrity check is performed before returning from the function.
## NX (Non-Executable Stack)

NX is enabled, meaning the stack memory region is not executable.

As a result, classic shellcode execution on the stack is not possible:

```
NOP NOP NOP SHELLCODE
```

followed by:

```
RET -> stack
```

will typically result in:

```
Segmentation fault
```
because execution of stack memory is blocked.

## No PIE (Position Independent Executable)

The binary is loaded at a fixed base address every time it is executed.

For example:

```
objdump -d level0
```

may show:

```
08048480 <main>
```

This address remains constant across executions.

With PIE enabled, `main()` would be located at a different address on each run.

## Implications for Exploitation

This combination of mitigations is very typical for educational CTF environments:

| Protection | Status
-- | --
ASLR | ❌
Canary | ❌
PIE | ❌
NX | ✅

## Common Attack Vectors
### Classical Buffer Overflow

Possible:

* * Overwriting the return address

Not possible:

* * Executing shellcode on the stack (due to NX)

Instead, attackers typically use:

* * ret2libc
* * ROP (Return-Oriented Programming)

### ret2libc

With ASLR disabled and PIE disabled, addresses remain stable.

This often allows direct calls such as:

```C
system("/bin/sh")
```

by overwriting the return address.

### Typical Stack Layout

```
padding
system()
exit()
"/bin/sh"
```

### Format String Exploitation

If the binary contains unsafe usage such as:

```C
printf(user_input);
```

then the following attacks become possible:

* * Memory disclosure (%x, %s)
* * Arbitrary memory writes (%n)
* * GOT overwriting

This is significantly easier when combined with:

* * No RELRO
* * No PIE
* * No ASLR

To check the relevant flags for a binary you can use:

```bash
checksec --file ./level1
```

Output:

```RELRO           STACK CANARY      NX            PIE             RPATH      RUNPATH      FILE
Partial RELRO   Canary found      NX enabled    No PIE          No RPATH   No RUNPATH   ./level1
```

To get the same behaviour for a binary you have to use the following flags while compiling:

```bash
gcc -m32 level1.c \
    -fno-stack-protector \
    -D_FORTIFY_SOURCE=0 \
    -Wl,-z,relro \
    -o level1
```

`no-pie` is the default for older OS. Using it as a compiling flag here would just lead to an error. It can be 
