/* callbacks.c — test indirect calls, function pointers.
 * Compile: gcc -O0 -g -o callbacks callbacks.c
 */
#include <stdio.h>

typedef int (*op_fn)(int, int);

static int add(int a, int b)  { return a + b; }
static int sub(int a, int b)  { return a - b; }
static int mul(int a, int b)  { return a * b; }

static int dispatch(op_fn fn, int a, int b) {
    return fn(a, b);
}

static void run_ops(int x, int y) {
    op_fn ops[3] = {add, sub, mul};
    const char *names[3] = {"add", "sub", "mul"};
    int i;
    for (i = 0; i < 3; i++) {
        printf("%s(%d, %d) = %d\n", names[i], x, y, dispatch(ops[i], x, y));
    }
}

int main(void) {
    run_ops(10, 3);
    return 0;
}
