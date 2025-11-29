import re
import sys
from pwn import *

def parse_assembly(assembly_code):
    hex_values = []
    # Split the input assembly code into lines
    lines = assembly_code.strip().splitlines()

    for line in lines:
        # Use regex to extract the hex code
        match = re.match(r'^\s*\w+\s+([\da-fA-F\s]+)', line)
        if match:
            hex_code = match.group(1)  # Get the hex code part
            # Split hex code into individual bytes and format
            hex_bytes = re.findall(r'\w{2}', hex_code)  # Find all two-character hex values
            for byte in hex_bytes:
                hex_values.append(f'\\x{byte}')
    # Join all hex values into a single string
    return ''.join(hex_values)


# Compare assemble instruction (hex)
def compare_asm(hex_string, shellcode_file):
    try:
        # Read the shellcode file
        with open(shellcode_file, 'r') as f:
            shellcode_content = f.read()

        # Normalize shellcode content: remove whitespace and newlines, keep \xHH
        shellcode_content = ''.join(shellcode_content.split())

        # Split both strings into lists of \xHH sequences
        hex_bytes = [hex_string[i:i+4] for i in range(0, len(hex_string), 4)]
        shellcode_bytes = [shellcode_content[i:i+4] for i in range(0, len(shellcode_content), 4)]

        # Compare the byte sequences
        differences = []
        max_len = max(len(hex_bytes), len(shellcode_bytes))

        for i in range(max_len):
            asm_byte = hex_bytes[i] if i < len(hex_bytes) else None
            shell_byte = shellcode_bytes[i] if i < len(shellcode_bytes) else None

            if asm_byte is None and shell_byte is not None:
                # Deleted byte: in shellcode_file but not in hex_string
                prev_bytes = shellcode_bytes[max(0, i-3):i]
                next_bytes = shellcode_bytes[i+1:i+4]
                context = f"{{{''.join(prev_bytes)}}}{shell_byte}{{{''.join(next_bytes)}}}"
                differences.append(f"Deleted at position {i}: {context}")
            elif asm_byte is not None and shell_byte is None:
                # New byte: in hex_string but not in shellcode_file
                prev_bytes = hex_bytes[max(0, i-3):i]
                next_bytes = hex_bytes[i+1:i+4]
                context = f"{{{''.join(prev_bytes)}}}{asm_byte}{{{''.join(next_bytes)}}}"
                differences.append(f"New at position {i}: {context}")
            elif asm_byte != shell_byte:
                # Modified byte: different values at the same position
                prev_bytes = shellcode_bytes[max(0, i-3):i]
                next_bytes = shellcode_bytes[i+1:i+4]
                context = f"{{{''.join(prev_bytes)}}} {shell_byte} -> {asm_byte} {{{''.join(next_bytes)}}}"
                differences.append(f"Modified at position {i}: {context}")

        # Print results
        if not differences:
            print("No differences found between the assembly and shellcode file.")
        else:
            print("Differences found:")
            for diff in differences:
                print(diff)

    except Exception as e:
        print(f"Error comparing files: {e}")


def main(asm_file, shellcode_file):
    try:
        assembly_code = open(asm_file, "r").read()
        # Parse the assembly code and get the hex values
        hex_string = parse_assembly(assembly_code)
        # print(hex_string)
        # Compare the string with shellcode file
        compare_asm(hex_string, shellcode_file)
    except Exception as e:
        info(f"Error occurred: {e}")

if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(f"Usage: python {sys.argv[0]} <asm_file> <shellcode_file>")
        sys.exit(1)

    asm_file = sys.argv[1]
    shellcode_file = sys.argv[2]
    main(asm_file, shellcode_file)
