/* crackme.c — simple password checker for testing.
 * Compile: gcc -O0 -g -o crackme crackme.c
 */
#include <stdio.h>
#include <string.h>

static int check_key(const char *input) {
    const char key[] = {0x72, 0x65, 0x76, 0x76, 0x79, 0x00}; /* "revvy" */
    int i;
    if (strlen(input) != 5)
        return 0;
    for (i = 0; i < 5; i++) {
        if ((input[i] ^ 0x41) != (key[i] ^ 0x41))
            return 0;
    }
    return 1;
}

static void print_banner(void) {
    puts("=== crackme v1 ===");
}

static void success_msg(void) {
    puts("Access granted!");
}

static void fail_msg(void) {
    puts("Access denied.");
}

int main(int argc, char *argv[]) {
    char buf[64] = {0};
    print_banner();
    printf("Enter key: ");
    if (!fgets(buf, sizeof(buf), stdin))
        return 1;
    /* strip newline */
    buf[strcspn(buf, "\n")] = '\0';
    if (check_key(buf))
        success_msg();
    else
        fail_msg();
    return 0;
}
