# RSA Encryption from Scratch in C++ with GMP

I have implemented RSA encryption-decryption algorithm from scratch in c++ using using GMP(GNU Multi-Precision)
(I learnt basic GMP functions on the go) library which is builtin support for Big-Integers, since RSA deals with very large primes ~2048 bits, it becomes crucial to have a c++ builtin support for such complex tasks. GMP has mpz_class which handles big integers in an object format. Functions like "import()","export()" ,"powm()" and 
"invert()" are part of the gmp library.

I have also attached a schematic map of how RSA works on a high level which was made on https://drive.google.com/file/d/1ikWJIkE71rhwzfROrzBuckX6TsK7rub3/view?usp=sharing

I found two very interesting and comprehensive videos on the topic, especially those explaining the mathematics behind RSA and the Miller-Rabin primality test, those are referred below.


## Features

- Miller-Rabin probabilistic primality testing (20 witnesses)
- Random prime generation using Mersenne Twister (cryptographically seeded)
- Key generation with Euler's totient and modular inverse
- Block encryption and decryption for arbitrarily long messages
- Chinese Remainder Theorem (CRT) decryption (~4× faster than standard)
- Full round-trip: string -> integer blocks -> ciphertext -> back to string


## Dependencies

---gmpxx, this was installed via MSYS2 UCRT64 terminal which is a package manager.
**You need to use the new complier installed by msys2 for gmp to actually work**

### Installing GMP on Windows (MSYS2)

Open the MSYS2 UCRT64 terminal and run:

```bash
pacman -S mingw-w64-ucrt-x86_64-gmp
```

### Installing GMP on Linux

```bash
sudo apt install libgmp-dev      # Debian / Ubuntu
sudo pacman -S gmp               # Arch
sudo dnf install gmp-devel       # Fedora
brew install gmp                 # macOS (Homebrew)
```

---

## References

- Rivest, Shamir, Adleman : *A Method for Obtaining Digital Signatures and Public-Key Cryptosystems* (1978) : https://people.csail.mit.edu/rivest/Rsapaper.pdf
- GMP documentation — https://gmplib.org/manual
- Why RSA works mathematically : https://youtu.be/AG5Q5H_nAWQ?si=Uy6kTRdzMS2lPBkz
- Miller-Rabin primality test : https://youtu.be/tBzaMfV94uA?si=IOcFduf7k_FL9tKu
