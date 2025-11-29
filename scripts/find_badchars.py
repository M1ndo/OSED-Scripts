#!/usr/bin/env python3
from ast import literal_eval
import argparse
from colorama import Fore
from keystone.keystone import KsError
import re


ARITHMETIC_MNEMONICS = ["add", "adc", "sub", "sbb"]
MOVE_MNEMONICS = ["mov", "movzx", "movsx", "lea"]

SRC_PTR_PATTERN = re.compile(r"(\w+),\s*(byte|word|dword)?\s*(ptr)?\s*(\w+:)?\[(.+?)\]")
DST_PTR_PATTERN = re.compile(r"(byte|word|dword)?\s*(ptr)?\s*(\w+:)?\[(.+?)\],\s*(\w+)")

def create_replaced_insn_str(adjust, adjusted_insn_str, ptr_reg, no_after_incdec):
    new_insn_str = ""
    for _ in range(abs(adjust)):
        new_insn_str += f"\n{'dec' if adjust > 0 else 'inc'} {ptr_reg}"

    new_insn_str += f"\n{adjusted_insn_str}"

    if not no_after_incdec:
        for _ in range(abs(adjust)):
            new_insn_str += f"\n{'inc' if adjust > 0 else 'dec'} {ptr_reg}"
    return new_insn_str


def replace_with_incdec(
    adjust, adjusted_insn_str, mnemonic, ptr_reg, op_reg, bad_chars, ptr_is_src
):
    is_same_reg = ptr_reg.strip(" +-") == op_reg.strip(" +-")
    is_arithmetic = mnemonic in ARITHMETIC_MNEMONICS

    if is_same_reg:
        if not ptr_is_src:
            # example: mov [eax + 0x20], eax
            return None
        if mnemonic not in (MOVE_MNEMONICS + ARITHMETIC_MNEMONICS):
            return None

    new_insn_str = create_replaced_insn_str(
        adjust,
        adjusted_insn_str,
        ptr_reg,
        no_after_incdec=is_same_reg and not is_arithmetic,
    )

    new_shellcode = assemble(new_insn_str)
    if not any(c in bad_chars for c in new_shellcode):
        return new_insn_str

    return None


def find_adjust(add_ptr, bad_chars):
    for i in range(1, 0x100 // 2):
        if (add_ptr + i) not in bad_chars and (add_ptr + i) < 0x100:
            return i
        elif ((add_ptr - i) & 0xFF) not in bad_chars:
            return -i


def parse_op_ptr(op_ptr, bad_chars):
    ptr_regs, nums = [], []
    for add_ptr in re.findall(r"([+-]?\s*\w+)", op_ptr):
        add_ptr = add_ptr.replace(" ", "")
        try:
            nums.append(int(add_ptr, 16) if "0x" in add_ptr else int(add_ptr, 10))
        except ValueError as e:
            ptr_regs.append(add_ptr[1:] if add_ptr[0] == "+" else add_ptr)

    add_ptr = nums[0] & 0xFF
    if add_ptr in bad_chars:
        return ptr_regs, add_ptr

    return None, None


def parse_insn(mnemonic, op_str):
    template = op_ptr = op_reg = ptr_is_src = None

    src_ptr_result = SRC_PTR_PATTERN.search(op_str)
    if src_ptr_result:
        op_reg, dat_type, is_ptr, seg_reg, op_ptr = map(
            lambda x: x if x else "", src_ptr_result.groups()
        )
        template = f"{mnemonic} {op_reg}, {dat_type} {is_ptr} {seg_reg}[{{}}]"
        ptr_is_src = True

    dst_ptr_result = DST_PTR_PATTERN.search(op_str)
    if dst_ptr_result:
        dat_type, is_ptr, seg_reg, op_ptr, op_reg = map(
            lambda x: x if x else "", dst_ptr_result.groups()
        )
        template = f"{mnemonic} {dat_type} {is_ptr} {seg_reg}[{{}}], {op_reg}"
        ptr_is_src = False

    return template, op_ptr, op_reg, ptr_is_src


def create_new_insn_str(mnemonic, op_str, bad_chars):
    template, op_ptr, op_reg, ptr_is_src = parse_insn(mnemonic, op_str)
    if not template:
        return None

    ptr_regs, add_ptr = parse_op_ptr(op_ptr, bad_chars)
    if not ptr_regs:
        return None

    adjust = find_adjust(add_ptr, bad_chars)
    if adjust is None:
        return None

    new_op = f"{'+'.join(ptr_regs)}{'%#+x' % (add_ptr + adjust)}"
    adjusted_insn_str = f"{template.format(new_op)}"

    for ptr_reg in ptr_regs:
        new_insn_str = replace_with_incdec(
            adjust, adjusted_insn_str, mnemonic, ptr_reg, op_reg, bad_chars, ptr_is_src
        )
        if new_insn_str:
            return new_insn_str

    return None

def replace_insn(insn_str, bad_chars):
    insn_str = insn_str.strip()

    try:
        insn_bytes = assemble(insn_str)
    except KsError as e:
        return None
    if not insn_bytes:
        return None
    if not any(c in bad_chars for c in insn_bytes):
        return None
    if " " not in insn_str:
        return None

    mnemonic = insn_str[: insn_str.index(" ")].strip()
    op_str = insn_str[insn_str.index(" ") :].strip()
    return create_new_insn_str(mnemonic, op_str, bad_chars)

def replace_instructions(code, bad_chars):
    new_code = []

    code = "\n".join(map(lambda x: x.split("//")[0], code.split("\n")))
    for insn_str in re.split(r"[\n\r;]", code):
        new_insn_str = replace_insn(insn_str, bad_chars)
        new_code.append(new_insn_str if new_insn_str else insn_str)

    return "\n".join(new_code)

def assemble(asm):
    from keystone import KS_ARCH_X86, KS_MODE_32, Ks

    ks = Ks(KS_ARCH_X86, KS_MODE_32)
    encoding, _ = ks.asm(asm)
    if encoding:
        return bytearray(encoding)

def disassemble(shellcode):
    from capstone import CS_ARCH_X86, CS_MODE_32, Cs

    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    return cs.disasm(shellcode, 0)

def find_bad_chars(instructions, bad_chars):
    asm = []
    for insn in instructions:
        found_bad_char = False
        bytecode = ""
        for b in insn.bytes:
            if b in bad_chars:
                found_bad_char = True
            bytecode += "%02x" % b
        asm.append((found_bad_char, bytecode, insn.mnemonic, insn.op_str))
    pad_length = max(map(lambda x: len(x[1]), asm)) + 1

    result = []
    ret = False
    for found_bad_char, bytecode, mnemonic, op_str in asm:
        if found_bad_char:
            ret = True
            bad_char_mark = f"{Fore.MAGENTA}[x]{Fore.RESET}"
            padded_bytecode = Fore.RED + bytecode + Fore.RESET + " " * (pad_length - len(bytecode))
            mnemonic = Fore.MAGENTA + mnemonic + Fore.RESET
            op_str = Fore.CYAN + op_str + Fore.RESET
            result.append(f"{bad_char_mark} {padded_bytecode}: {mnemonic} {op_str}")
        else:
            bad_char_mark = f"{Fore.CYAN}[ ]{Fore.RESET}"
            padded_bytecode = Fore.GREEN + bytecode + Fore.RESET + " " * (pad_length - len(bytecode))
            mnemonic = Fore.LIGHTYELLOW_EX + mnemonic + Fore.RESET
            op_str = Fore.LIGHTWHITE_EX + op_str + Fore.RESET
            result.append(f"{bad_char_mark} {padded_bytecode}: {mnemonic} {op_str}")
    return "\n".join(result), ret

def check_badchars(shellcode, bad_chars=b"\x00"):
  """ Check for bad characters """
  contains_bad_chars = any(c in bad_chars for c in shellcode)
  if contains_bad_chars:
      instructions = disassemble(shellcode)
      asm, ret = find_bad_chars(instructions, bad_chars)
      print("\n# bad chars were found in the shellcode")
      print(asm)

      # print(f"{Fore.CYAN}[+]{Fore.RESET} Attempting to replace bad instructions")
      # if ret:
      #     new_code = replace_instructions(asm, bad_chars)
      #     print(f"{Fore.CYAN}[+]{Fore.RESET} New Assembly Code")
      #     print("\n"*10)
      #     print(new_code)
  return

def main():
  parser = argparse.ArgumentParser(description="Find bad characters in shellcode")
  parser.add_argument("-s", "--shellcode", help="Shellcode file to check")
  parser.add_argument("-b", "--badchars", help="List of bad characters (\\x00,\\0x0a...)", default="\\x00")
  args = parser.parse_args()

  if args.shellcode:
    badchars = literal_eval(f"b'{args.badchars}'")
    print(f"[+] Checking for bad characters [{badchars}]")
    with open(args.shellcode, 'rb') as shell:
      shellcode = shell.read()
      check_badchars(shellcode, badchars)
  else:
    print("No shellcode file provided")

if __name__ == '__main__':
  main()
