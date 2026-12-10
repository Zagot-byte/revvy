#include <stdio.h>
#include <string.h>

int xor_byte(int x) {
    return x ^ 0x5a;
}

void print_msg(const char *msg) {
    printf("%s\n", msg);
}

int main(int argc, char *argv[]) {
    print_msg("Hello, world!");
    char buf[32];
    strcpy(buf, "test");
    printf("xor: %x\n", xor_byte(42));
    return 0;
}
