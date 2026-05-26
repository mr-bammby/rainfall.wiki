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

Used command:

```bash
readelf -x .rodata level0 | grep "No \!"
```

Example output:

```bash
0x080c5350 4e6f2021 0a004641 54414c3a 206b6572 No !..FATAL: ker
```

The address associated with the string can be saved for convinience into an environmental variable

```bash
export STRING_ADDRESS="80c5350"
```

---

## Step 2 – Identify Where the String Is Referenced

The location in the disassembly where the `"No !"` string is referenced should then be determined.

Used command:

```bash
objdump -d level0 | grep $STRING_ADDRESS
```

Example output:

```bash
8048f5f:	b8 50 53 0c 08       	mov    $0x80c5350,%eax
```

`STRING_ADDRESS` will resolve in the address identified in the previous step.

The assembly instruction referencing the string can again be persisted with

```bash
export INSTRUCTION_ADDRESS="8048f5f"
```
into an environmental variable.

---

## Step 3 – Locate the Conditional Jump and Comparison

The disassembly surrounding the previously identified instruction should be examined in order to locate the conditional jump responsible for validating the input.

Example command:

```bash
objdump -d level0 | grep $INSTRUCTION_ADDRESS -A20 -B20
```

The comparison instruction immediately preceding the conditional jump should be analyzed. A hardcoded comparison value is typically present and represents the required input.

When not visible with the given `grep` range yet, the `main` can be analyzed as follows:

Used command:

```bash
objdump -d -M intel level0 | sed -n '/<main>:/,/^$/p'
```

Example output:

```bash
08048ec0 <main>:
 8048ec0:	55                   	push   ebp
 8048ec1:	89 e5                	mov    ebp,esp
 8048ec3:	83 e4 f0             	and    esp,0xfffffff0
 8048ec6:	83 ec 20             	sub    esp,0x20
 8048ec9:	8b 45 0c             	mov    eax,DWORD PTR [ebp+0xc]
 8048ecc:	83 c0 04             	add    eax,0x4
 8048ecf:	8b 00                	mov    eax,DWORD PTR [eax]
 8048ed1:	89 04 24             	mov    DWORD PTR [esp],eax
 8048ed4:	e8 37 08 00 00       	call   8049710 <atoi>
 8048ed9:	3d a7 01 00 00       	cmp    eax,0x1a7
 8048ede:	75 78                	jne    8048f58 <main+0x98>
 [...]
 8048f4a:	c7 04 24 48 53 0c 08 	mov    DWORD PTR [esp],0x80c5348
 8048f51:	e8 ea b6 00 00       	call   8054640 <execv>
 8048f56:	eb 28                	jmp    8048f80 <main+0xc0>
[...]
 8048f5f:	b8 50 53 0c 08       	mov    eax,0x80c5350
[...]
 8048f7b:	e8 b0 12 00 00       	call   804a230 <_IO_fwrite>
 8048f80:	b8 00 00 00 00       	mov    eax,0x0
 8048f85:	c9                   	leave  
 8048f86:	c3                   	ret    
[...]
 8048f8f:	90                   	nop
```

We can see that the first argument is parsed into an integer and then compared to the value 423 (`0x1a7` in the cmp instruction).

Save the hardcoded value 

```bash
export HARDCODED_VALUE="423"
```

We further see that after the comparison was successful a command is executed. The assumption is, that it might be /bin/sh.

Used command:

```bash
readelf -x .rodata level0 | grep "/bin"
```

Example output:

```bash
0x080c5340 03000000 01000200 2f62696e 2f736800 ......../bin/sh.
```

This shows that the call argument for `execv` is the string `/bin/sh`. Successfully passing the comparison `cmp` should directly open a shell environment.

---

## Step 4 – Unlock the Binary

The executable should then be run using the hardcoded value identified during analysis.

Example:

```bash
./level0 $HARDCODED_VALUE
```

Replace `HARDCODED_VALUE` with the discovered value if not saved in an environmental variable already.

If the correct value is supplied, access to a shell should be granted.

---

## Step 5 – Retrieve the Password

After successful execution, the password may be retrieved as instructed in the subject.

Example:

```bash
cat /home/user/level1/.pass
```

The password should then be recorded for use in the next level.

# Pass

```
1fe8a524fa4bec01ca4ea2a869af2a02260d4a7d5fe7e7c24d8617e6dca12d3a
```