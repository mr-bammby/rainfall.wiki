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
