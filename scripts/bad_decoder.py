import sys

def find_replacement_pairs(badchars):
    """
    Find pairs of bytes that sum to each bad character, ensuring the pair values
    are not in badchars.
    Returns two byte strings: one for the first addend (charstoadd) and one for the second (replacechars).
    """
    charstoadd = bytearray()
    replacechars = bytearray()
    
    for bad in badchars:
        # Try to find two bytes that sum to the bad character
        found = False
        for i in range(1, 256):  # Start from 1 to avoid 0x00 unless necessary
            a = i
            b = (bad - a) & 0xff  # Ensure b is a single byte
            if a != bad and b != bad and a not in badchars and b not in badchars:
                charstoadd.append(a)
                replacechars.append(b)
                found = True
                break
        if not found:
            raise ValueError(f"Could not find valid replacement pair for bad character \\x{bad:02x}")
    
    return bytes(charstoadd), bytes(replacechars)

def print_replacement_equations(badchars, charstoadd, replacechars):
    """
    Print the replacement equations in the format: 0xa + 0xb = 0xc
    """
    for i in range(len(badchars)):
        print(f"0x{charstoadd[i]:02x} + 0x{replacechars[i]:02x} = 0x{badchars[i]:02x}")

def main(badchars_input):
    # Convert hex string (e.g., "\x00\x09\x0a") to bytes
    try:
        badchars = bytes.fromhex(badchars_input.replace('\\x', ''))
    except ValueError:
        print("Error: Invalid hex string. Please provide bad characters in the format \\x00\\x09\\x0a...")
        sys.exit(1)
    
    # Generate replacement pairs
    charstoadd, replacechars = find_replacement_pairs(badchars)
    
    # Print the replacement equations
    print_replacement_equations(badchars, charstoadd, replacechars)
    
    # Return for potential further use
    return charstoadd, replacechars

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python script.py \"\\x00\\x09\\x0a\\x0b\\x0c\\x0d\\x20\"")
        sys.exit(1)
    
    badchars_input = sys.argv[1]
    main(badchars_input)
