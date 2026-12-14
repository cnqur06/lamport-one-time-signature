import secrets
from lamport import generate_keys, sign, verify


def run_testcase(case_num, original_msg, altered_msg, tamper_index=0):
    print(f"=== Test Case {case_num} ===")
    X, Y = generate_keys(256, case_num)
    S = sign(X, original_msg)


    valid_result = verify(original_msg, S, Y)
    print(f"  1. Original message verified: {valid_result} (expected True)")
    assert valid_result is True, f"Test {case_num} failed: valid signature should verify True"


    altered_result = verify(altered_msg, S, Y)
    print(f"  2. Altered message rejected:  {not altered_result} (verify returned {altered_result}, expected False)")
    assert altered_result is False, f"Test {case_num} failed: altered message should verify False"

    # 3. Verify the original message with a bad (tampered) signature
    bad_S = list(S)
    bad_S[tamper_index] = secrets.token_bytes(128)
    bad_sig_result = verify(original_msg, bad_S, Y)
    print(f"  3. Bad signature rejected:    {not bad_sig_result} (verify returned {bad_sig_result}, expected False)")
    assert bad_sig_result is False, f"Test {case_num} failed: bad signature should verify False"

    print(f"Test Case {case_num}: PASS\n")


def main():
    test_cases = [
        ("hello", "hellp", 0),
        ("Lamport One-Time Signature", "Lamport One-Time Signaturf", 5),
        ("Transfer $500 to Alice", "Transfer $5000 to Alice", 128),
        ("Post-quantum hash-based scheme", "Post-quantum hash-based schema", 255),
        ("Single-use key verification test", "Single-use key verification!", 42),
    ]

    for idx, (orig, alt, tamper_idx) in enumerate(test_cases, start=1):
        run_testcase(idx, orig, alt, tamper_idx)

    print("All 5 test cases passed!")


if __name__ == "__main__":
    main()
