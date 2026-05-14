# Intro

# Tools


Several standard Linux binary analysis tools are used throughout this exercise.  
This chapter provides a brief explanation of each tool and the flags used during the analysis process.

---

# `readelf`

## Purpose

The `readelf` utility is used to display information about ELF (Executable and Linkable Format) binaries. It is commonly used for inspecting sections, headers, symbols, and raw binary data.

---

## Command Used

```bash
readelf -x .rodata level0
```

---

## Flag Explanation

| Flag | Description |
|---|---|
| `-x` | Displays the hexadecimal dump of a specified section. |
| `.rodata` | Refers to the read-only data section, which typically contains static strings and constants. |

---

## Why It Is Used

The `.rodata` section frequently stores output strings such as:

```text
No !
Access granted
Password:
```

Locating these strings helps identify important execution paths within the binary.

---

# `grep`

## Purpose

The `grep` utility is used to search for matching text patterns within command output or files.

---

## Commands Used

```bash
readelf -x .rodata level0 | grep "No !"
```

```bash
objdump -d level0 | grep 080484a4
```

---

## Common Flags

| Flag | Description |
|---|---|
| `-A<number>` | Displays lines after the match. |
| `-B<number>` | Displays lines before the match. |
| `-i` | Performs case-insensitive matching. |
| `-n` | Displays line numbers. |

---

## Example

```bash
objdump -d level0 | grep 080484a4 -A20 -B20
```

This command displays 20 lines before and after the matching address in order to provide assembly context.

---

# `objdump`

## Purpose

The `objdump` utility is used to display information about object files and executables. It is especially useful for disassembling binaries into assembly instructions.

---

## Command Used

```bash
objdump -d level0
```

---

## Flag Explanation

| Flag | Description |
|---|---|
| `-d` | Disassembles executable sections into assembly code. |

---

## Why It Is Used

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

# Pipes (`|`)

## Purpose

The pipe operator sends the output of one command directly into another command.

---

## Example

```bash
objdump -d level0 | grep cmp
```

---

## Why It Is Used

Pipes simplify analysis by filtering large outputs and displaying only relevant information.

Without pipes, tools such as `objdump` may generate hundreds or thousands of lines of output.

---

# Context Flags in `grep`

## `-A`

Displays lines **after** the matching result.

Example:

```bash
grep "cmp" -A5
```

Displays 5 lines after each match.

---

## `-B`

Displays lines **before** the matching result.

Example:

```bash
grep "cmp" -B5
```

Displays 5 lines before each match.

---

## Combined Usage

```bash
grep "cmp" -A10 -B10
```

Displays 10 lines before and after the match, providing useful assembly context.

---

## Summary

The following tools are commonly combined during reverse engineering tasks:

| Tool | Primary Usage |
|---|---|
| `readelf` | Inspect ELF sections and binary metadata |
| `objdump` | Disassemble binaries into assembly |
| `grep` | Filter and search output |
| Pipes (`|`) | Chain commands together |

These utilities provide an efficient workflow for identifying strings, locating references, tracing execution flow, and discovering hardcoded values within executables.



# Levels

* [LEVEL 0](https://github.com/mr-bammby/rainfall/wiki/LEVEL-0)
* [LEVEL 1](https://github.com/mr-bammby/rainfall/wiki/LEVEL-1)
* [LEVEL 2](https://github.com/mr-bammby/rainfall/wiki/LEVEL-2)
* [LEVEL 3](https://github.com/mr-bammby/rainfall/wiki/LEVEL-3)
* [LEVEL 4](https://github.com/mr-bammby/rainfall/wiki/LEVEL-4)

