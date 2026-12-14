import math
import hashlib
import secrets


def _bit_exist(number, index):
    return ((number >> index) & 1) >= 1


def H(message, n):
    n_bytes = math.ceil(n / 8)
    hash_bytes = list(hashlib.shake_256(message.encode()).digest(n_bytes))
    d = [None] * n
    for i in range(0, n_bytes):
        current_byte = hash_bytes[i]
        for b in range(8):
            current_index = i * 8 + b
            if current_index >= n:
                return d
            d[current_index] = _bit_exist(current_byte, b) * 1
    return d

def G(x):
    return hashlib.sha256(x).hexdigest()

def generate_keys(n, cnt):
    X = [None] * n
    with open('priv_X.txt', mode = 'a' ) as f:
        print("BEGIN PRIVATE KEY\n", file = f)
    for i in range(n):
        X[i] = [secrets.token_bytes(128) for _ in range(2)]
    Y = [None] * n
    for i in range(n):
        Y[i] = [G(x) for x in X[i]]
    return X, Y


def sign(X, message):
    n = len(X)

    S = [None] * n
    d = H(message, n)
    for i in range(n):
        S[i] = X[i][d[i]]
    
    return S

def verify(message, signature, Y):
    n = len(Y)
    if len(signature) != n:
        return False
    d = H(message, n)
    for i in range(n):
        if G(signature[i]) != Y[i][d[i]]:
            return False

    return True
    


if __name__ == "__main__":
    cnt = 0
    X, Y = generate_keys(256, cnt)
    print(f"type of key X is {type(X)}")
    S = sign(X, "hello")
    print(verify("hello", S, Y))
    print(verify("hellp", S, Y))
    S[0] = secrets.token_bytes(128)
    print(verify("hello", S, Y))

