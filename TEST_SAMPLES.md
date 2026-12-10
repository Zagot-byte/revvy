# Test samples for revvy

Once extraction + extraction is working, test on these binaries. All are **safe to analyse** (never run them, only reverse-engineer).

## Easy DIY samples (compile yourself)

Build these in `tests/samples/` to have known structure:

```bash
# crackme: simple password check
cat > tests/samples/crackme.c <<'EOF'
#include <stdio.h>
#include <string.h>

int check_password(const char *input) {
    const char *correct = "super_secret_key";
    if (strlen(input) != strlen(correct)) return 0;
    for (int i = 0; i < strlen(correct); i++) {
        if (input[i] ^ 0x5a != correct[i] ^ 0x5a) return 0;
    }
    return 1;
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("Usage: %s <password>\n", argv[0]);
        return 1;
    }
    if (check_password(argv[1])) {
        printf("Access granted!\n");
        return 0;
    } else {
        printf("Access denied.\n");
        return 1;
    }
}
EOF
gcc -o tests/samples/crackme tests/samples/crackme.c
```

```bash
# callbacks: function pointers, indirect calls
cat > tests/samples/callbacks.c <<'EOF'
#include <stdio.h>
#include <stdlib.h>

typedef int (*compare_t)(int a, int b);

int cmp_asc(int a, int b) { return a - b; }
int cmp_desc(int a, int b) { return b - a; }

void sort_with_cmp(int *arr, int n, compare_t cmp) {
    for (int i = 0; i < n - 1; i++) {
        for (int j = 0; j < n - i - 1; j++) {
            if (cmp(arr[j], arr[j+1]) > 0) {
                int tmp = arr[j];
                arr[j] = arr[j+1];
                arr[j+1] = tmp;
            }
        }
    }
}

int main() {
    int arr[] = {3, 1, 4, 1, 5, 9};
    sort_with_cmp(arr, 6, cmp_asc);
    for (int i = 0; i < 6; i++) printf("%d ", arr[i]);
    printf("\n");
    return 0;
}
EOF
gcc -o tests/samples/callbacks tests/samples/callbacks.c
```

```bash
# recursion: tail and mutual
cat > tests/samples/recursion.c <<'EOF'
#include <stdio.h>

int factorial(int n) {
    if (n <= 1) return 1;
    return n * factorial(n - 1);
}

int is_even(int n);
int is_odd(int n) {
    if (n == 0) return 0;
    return is_even(n - 1);
}
int is_even(int n) {
    if (n == 0) return 1;
    return is_odd(n - 1);
}

int main() {
    printf("5! = %d\n", factorial(5));
    printf("7 is %s\n", is_even(7) ? "even" : "odd");
    return 0;
}
EOF
gcc -o tests/samples/recursion tests/samples/recursion.c
```

## Public crackme binaries

From **crackme.one** (https://crackme.one):

- **Easy**:
  - `crackme.one/static/crackme/5baa61e4b923f/keygenme_v1.0.elf.zip` (simple keygen)
  - Most "0 stars" difficulty crackmes are <50 KB
  
- Browse and pick any marked **Linux x86_64 / 0–1 stars** for warm-up

## GitHub proof-of-concept malware (safe analysis-only)

These are intentionally simple PoCs, **do NOT execute**:

- **Shellcode examples**: https://github.com/peterferrie/shellcode (small asm snippets)
- **OWASP demos**: https://github.com/OWASP/owasp-mstg (Android/iOS but good structure)
- **Malware traffic analysis**: https://www.malware-traffic-analysis.net/ (offers pcaps + binaries for study)

## CTF challenge binaries

- **PicoCTF** (https://picoctf.org/): free, beginner-friendly, often Linux ELF
- **HackTheBox** (https://www.hackthebox.com/): "Pwn" and "Reverse" challenges
- **AngstromCTF** (https://angstromctf.com/): good starter rev challenges

Download after a CTF ends and they're released publicly.

## What to verify when you test

For each binary, revvy should produce:

1. ✓ Correct entry point in `frontier.json`
2. ✓ All functions reachable from entry listed in `order`
3. ✓ Call edges in `callgraph.json` match the binary structure
4. ✓ Main function identified
5. ✓ Imports (strcmp, printf, etc.) in `imports.json`
6. ✓ No PLT stubs / CRT boilerplate in the analysed functions
7. ✓ Decompiled code in `fn/<addr>.json` is readable C

## Once the model is wired

Run on `crackme` with the model and check:

```bash
revvy tests/samples/crackme
```

The report should say something like:
- "Takes a password on the command line"
- "XORs it with 0x5a and compares to a constant string"
- "Prints 'Access granted' or 'Access denied'"
- **With evidence**: call sites, constants, strings cited
