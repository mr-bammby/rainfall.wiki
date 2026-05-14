# Intro

This guide describes the process used to identify the hardcoded value required to unlock the `level0` executable. The procedure relies on static analysis techniques using common ELF analysis tools.

# Exploit

In`level0` challenge is solved through **static reverse engineering** and discovery of a **hardcoded comparison value** embedded directly inside the binary.

The objective is to identify the value expected by the program and supply it as input.

---

## Type of Exploit

### Hardcoded Value Discovery

The vulnerability exploited in this challenge is the presence of a hardcoded authentication value inside the executable.

The binary performs an internal comparison between:

- user-supplied input
- a constant value embedded in assembly instructions

Because the value is stored directly inside the program code, it can be extracted through static analysis.

---


# Step by step

## Step 0 – Execute the Binary with Random Input

The executable should first be tested using arbitrary input in order to observe its behavior.

Example:

```bash
./level0 test
```

The program is expected to return:

```text
No !
```

This confirms that input validation is being performed internally.

---

## Step 1 – Locate the `"No !"` String in the Binary

The address of the `"No !"` string should be identified within the `.rodata` section of the ELF binary.

Example command:

```bash
readelf -x .rodata level0 | grep "No !"
```

The address associated with the string should be noted for later use.

---

## Step 2 – Identify Where the String Is Referenced

The location in the disassembly where the `"No !"` string is referenced should then be determined.

Example command:

```bash
objdump -d level0 | grep STRING_ADDRESS
```

Replace `STRING_ADDRESS` with the address identified in the previous step.

The assembly instruction referencing the string should be recorded.

---

## Step 3 – Locate the Conditional Jump and Comparison

The disassembly surrounding the previously identified instruction should be examined in order to locate the conditional jump responsible for validating the input.

Example command:

```bash
objdump -d level0 | grep INSTRUCTION_ADDRESS -A20 -B20
```

Replace `INSTRUCTION_ADDRESS` with the instruction address found in Step 2.

The comparison instruction immediately preceding the conditional jump should be analyzed. A hardcoded comparison value is typically present and represents the required input.

The hardcoded value should be noted.

---

## Step 4 – Unlock the Binary

The executable should then be run using the hardcoded value identified during analysis.

Example:

```bash
./level0 HARDCODED_VALUE
```

Replace `HARDCODED_VALUE` with the discovered value.

If the correct value is supplied, access should be granted.

---

## Step 5 – Retrieve the Password

After successful execution, the password may be retrieved as instructed in the subject.

Example:

```bash
cat /home/user/.pass
```

The password should then be recorded for use in the next level.

# Pass

```
1fe8a524fa4bec01ca4ea2a869af2a02260d4a7d5fe7e7c24d8617e6dca12d3a
```