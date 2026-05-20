# Intro

This guide describes the process used to exploit a heap-based buffer overflow vulnerability in the `level6` executable. The vulnerability allows an attacker to overwrite critical control data stored on the heap due to unsafe usage of `strcpy()`.

The objective is to overwrite a function pointer allocated on the heap so that it points to an alternative function `<n>`, ultimately triggering execution of `system()`.

# Exploit

The `level6` binary contains a heap overflow vulnerability caused by copying user-supplied command-line arguments directly into a fixed-size heap buffer without validating the input length.

Because the data buffer and a structure containing a function pointer are allocated sequentially on the heap, it is possible to:

- Fill the designated data buffer to its capacity
- Overflow past the boundary of the allocated chunk
- Corrupt the adjacent function pointer to hijack the control flow

---

# Type of Exploit

## Heap-Based Buffer Overflow

The vulnerability occurs because `malloc` reserves a static space on the heap, but `strcpy` does not respect boundaries when copying data:

```c
strcpy(d->name, argv[1]);